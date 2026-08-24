from __future__ import annotations

import json
from pathlib import Path
import shutil
import stat
import tempfile
import unittest

from tests._live_runtime_support import (
    minimal_python_runtime_roots,
    resolved_python_executable,
)
from proofgraph.canonical import sha256_digest
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.codex_executor import CodexRunObservation
from proofgraph_research.codex_worker import (
    CODEX_BUBBLEWRAP_AUTH_MOUNT,
    CODEX_BUBBLEWRAP_PERMISSION_PROFILE,
    CODEX_BUBBLEWRAP_STATE_MOUNT,
    CODEX_WORKER_PROFILE,
)
from proofgraph_research.models import ProposedResearchAction, ResearchCheckVerdict
from proofgraph_spider_research.end_to_end_codex import (
    CODEX_ROLE_CONSTRUCTOR,
    CODEX_ROLE_FORMALIZER,
    build_spider_codex_role_action,
)
from proofgraph_spider_research.end_to_end_live import (
    SPIDER_LIVE_CODEX_AUTH_ENTRIES,
    SPIDER_LIVE_CODEX_EFFECTIVE_CONFIG,
    SPIDER_LIVE_CODEX_INHERITED_ENVIRONMENT_NAMES,
    SpiderLiveCodexBoundaryConfig,
    SpiderLiveCodexBoundaryError,
    SpiderLiveCodexBoundaryManifest,
    SpiderLiveCodexExecutorFactory,
)


FAKE_CODEX = r'''#!/usr/bin/python3 -S
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys


argv = sys.argv[1:]
sys.stdin.buffer.read()


def option(name: str) -> str:
    index = argv.index(name)
    return argv[index + 1]


request = json.loads(Path("control/request.json").read_text(encoding="utf-8"))
task = json.loads(Path(request["target"]["path"]).read_text(encoding="utf-8"))
role = task["role"]
memo_roles = {
    "constructor": "constructor_memo",
    "falsifier": "falsifier_memo",
    "skeptic": "skeptic_memo",
}
path_for_role = {
    **{memo_role: f"{role}.md" for role, memo_role in memo_roles.items()},
    "lean_candidate": task["source_path"],
}
contracts = [
    (
        path_for_role[specification["role"]],
        specification["role"],
        specification["media_types"][0],
    )
    for specification in request["execution_metadata"]["output_role_specs"]
]

outputs = []
for relative, semantic_role, media_type in sorted(contracts):
    payload = f"fake role={role}; path={relative}\n".encode("utf-8")
    path = Path("outputs") / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)
    outputs.append(
        {
            "media_type": media_type,
            "path": relative,
            "role": semantic_role,
            "sha256": "sha256:" + hashlib.sha256(payload).hexdigest(),
            "size_bytes": len(payload),
        }
    )

manifest = {
    "execution_metadata_digest": request["execution_metadata_digest"],
    "outputs": outputs,
    "schema_version": request["schema_version"],
    "status": "completed",
    "summary": "deterministic fake Codex completed",
}
Path(option("--output-last-message")).write_text(
    json.dumps(manifest, sort_keys=True),
    encoding="utf-8",
)
events = [
    {"thread_id": "fake-live-boundary", "type": "thread.started"},
    {"type": "turn.started"},
    {
        "type": "turn.completed",
        "usage": {
            "cached_input_tokens": 0,
            "input_tokens": 10,
            "output_tokens": 5,
            "reasoning_output_tokens": 1,
        },
    },
]
for event in events:
    print(json.dumps(event, sort_keys=True), flush=True)
'''


def _digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class SpiderLiveCodexBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve(strict=True)
        self.bin_root = self.root / "bin"
        self.scratch_root = self.root / "scratch"
        self.codex_home = self.root / "codex-home"
        self.bin_root.mkdir()
        self.scratch_root.mkdir()
        self.codex_home.mkdir(mode=0o700)
        self.codex_home.chmod(0o700)
        self.fake_codex = self.bin_root / "codex"
        self.fake_codex.write_text(
            FAKE_CODEX.replace(
                "#!/usr/bin/python3",
                f"#!{resolved_python_executable().as_posix()}",
            ),
            encoding="utf-8",
        )
        self.fake_codex.chmod(
            self.fake_codex.stat().st_mode
            | stat.S_IXUSR
            | stat.S_IXGRP
            | stat.S_IXOTH
        )
        self.auth_secret = b'{"token":"do-not-retain-this-secret"}\n'
        auth = self.codex_home / SPIDER_LIVE_CODEX_AUTH_ENTRIES[0]
        auth.write_bytes(self.auth_secret)
        auth.chmod(0o600)
        self.bwrap = Path(shutil.which("bwrap") or "").resolve(strict=True)
        self.runtime_roots = minimal_python_runtime_roots(self.fake_codex)
        self.config = self._config()
        self.manifest = self.config.manifest()
        self.factory = SpiderLiveCodexExecutorFactory(
            self.config,
            expected_boundary_profile=self.manifest.boundary_profile,
        )
        self.store = FilesystemContentAddressedStore(self.root / "store")

    def _config(self, **changes: object) -> SpiderLiveCodexBoundaryConfig:
        values: dict[str, object] = {
            "model": "gpt-5.6-sol",
            "codex_executable": self.fake_codex,
            "bubblewrap_executable": self.bwrap,
            "ripgrep_executable": self.fake_codex,
            "read_only_runtime_roots": self.runtime_roots,
            "codex_home": self.codex_home,
            "scratch_root": self.scratch_root,
        }
        values.update(changes)
        return SpiderLiveCodexBoundaryConfig(**values)  # type: ignore[arg-type]

    def _action(
        self,
        *,
        model: str = "gpt-5.6-sol",
        role: str = CODEX_ROLE_CONSTRUCTOR,
        max_network_requests: int = 256,
        store: FilesystemContentAddressedStore | None = None,
    ) -> tuple[ProposedResearchAction, dict[str, bytes]]:
        selected_store = store or self.store
        snapshot = b"exact knowledge-controlled snapshot"
        subject = b"exact FourTwos subject"
        snapshot_digest = sha256_digest(snapshot)
        subject_digest = sha256_digest(subject)
        contexts = tuple(sorted((snapshot_digest, subject_digest)))
        action = build_spider_codex_role_action(
            adapter_id="proofgraph.spiders.research.live-boundary-test.v1",
            role=role,
            model=model,
            frontier_digest=_digest("live boundary frontier"),
            snapshot_payload_digest=snapshot_digest,
            subject_payload_digest=subject_digest,
            context_payload_digests=contexts,
            source_path=(
                "ProofGraphSpiderUniversal/GeneratedFourTwosFamily.lean"
                if role == CODEX_ROLE_FORMALIZER
                else None
            ),
            audit_path=(
                "ProofGraphSpiderUniversal/GeneratedFourTwosFamilyAudit.lean"
                if role == CODEX_ROLE_FORMALIZER
                else None
            ),
            max_wall_time_ms=10_000,
            max_tool_calls=8,
            max_network_requests=max_network_requests,
        )
        target = action.new_input_blobs[0].payload
        resolved = {
            action.envelope.target_digest: target,
            snapshot_digest: snapshot,
            subject_digest: subject,
        }
        for digest, payload in resolved.items():
            selected_store.put(payload, expected_id=digest)
        return action, resolved

    def test_manifest_is_canonical_digest_bound_and_credential_free(self) -> None:
        reopened = SpiderLiveCodexBoundaryManifest.from_bytes(
            self.manifest.to_bytes()
        )

        self.assertEqual(reopened, self.manifest)
        self.assertEqual(reopened.payload_digest, self.manifest.payload_digest)
        self.assertTrue(
            reopened.boundary_profile.endswith(reopened.payload_digest)
        )
        self.assertEqual(
            reopened.to_dict()["runner_effective_config"],
            [
                {"key": key, "value": value}
                for key, value in SPIDER_LIVE_CODEX_EFFECTIVE_CONFIG
            ],
        )
        self.assertEqual(
            reopened.to_dict()["inherited_environment_names"],
            list(SPIDER_LIVE_CODEX_INHERITED_ENVIRONMENT_NAMES),
        )
        manifest_value = reopened.to_dict()
        self.assertEqual(
            manifest_value["worker_profile"],
            "proofgraph.research.codex-cli-worker/4",
        )
        self.assertEqual(manifest_value["worker_profile"], CODEX_WORKER_PROFILE)
        self.assertEqual(manifest_value["schema_version"], 7)
        self.assertEqual(
            manifest_value["model_command_aliases"],
            [
                {
                    "command": "rg",
                    "source_path": self.fake_codex.as_posix(),
                    "target_path": "/usr/local/bin/rg",
                }
            ],
        )
        self.assertEqual(manifest_value["hosted_web_search"], "live")
        self.assertEqual(
            manifest_value["model_command_network"],
            "enabled-unrestricted",
        )
        self.assertEqual(
            manifest_value["codex_home_surface"],
            {
                "auth_mount_path": CODEX_BUBBLEWRAP_AUTH_MOUNT,
                "auth_source_path": (self.codex_home / "auth.json").as_posix(),
                "credential_contents_hashed": False,
                "credential_contents_retained": False,
                "entries": list(SPIDER_LIVE_CODEX_AUTH_ENTRIES),
                "source_path": self.codex_home.as_posix(),
                "state_mount_path": CODEX_BUBBLEWRAP_STATE_MOUNT,
                "state_retained": False,
                "state_storage": "per-invocation-tmpfs",
            },
        )
        self.assertNotIn(self.auth_secret, reopened.to_bytes())
        with self.assertRaises(SpiderLiveCodexBoundaryError):
            SpiderLiveCodexExecutorFactory(
                self.config,
                expected_boundary_profile="another-boundary-profile",
            )

    def test_factory_runs_fake_codex_through_real_bubblewrap_and_checker(
        self,
    ) -> None:
        for role in (CODEX_ROLE_CONSTRUCTOR, CODEX_ROLE_FORMALIZER):
            with self.subTest(role=role):
                action, resolved = self._action(role=role)

                executor = self.factory(action, self.store)
                attempt = executor.execute(action, resolved)

                self.assertIsNotNone(attempt.submission)
                self.assertIsNotNone(attempt.check_result)
                assert attempt.submission is not None
                assert attempt.check_result is not None
                self.assertEqual(
                    attempt.check_result.verdict,
                    ResearchCheckVerdict.VALID_CANDIDATE,
                )
                observation = CodexRunObservation.from_bytes(
                    attempt.submission.outputs[-1].payload
                )
                self.assertEqual(observation.telemetry.status, "succeeded")
                self.assertEqual(
                    observation.invocation_argv[0],
                    self.bwrap.as_posix(),
                )
                model_index = observation.invocation_argv.index("--model")
                self.assertEqual(
                    observation.invocation_argv[model_index + 1],
                    self.config.model,
                )
                self.assertIn(
                    "default_permissions="
                    f'"{CODEX_BUBBLEWRAP_PERMISSION_PROFILE}"',
                    observation.invocation_argv,
                )
                self.assertNotIn("--sandbox", observation.invocation_argv)
                triples = tuple(
                    zip(
                        observation.invocation_argv,
                        observation.invocation_argv[1:],
                        observation.invocation_argv[2:],
                    )
                )
                self.assertIn(
                    (
                        "--ro-bind",
                        (self.codex_home / "auth.json").as_posix(),
                        CODEX_BUBBLEWRAP_AUTH_MOUNT,
                    ),
                    triples,
                )
                self.assertIn(
                    ("--setenv", "CODEX_HOME", CODEX_BUBBLEWRAP_STATE_MOUNT),
                    triples,
                )
                self.assertNotIn(
                    ("--ro-bind", self.codex_home.as_posix()),
                    tuple(
                        zip(
                            observation.invocation_argv,
                            observation.invocation_argv[1:],
                        )
                    ),
                )
                self.assertNotIn(
                    self.auth_secret,
                    "\0".join(observation.invocation_argv).encode("utf-8"),
                )
                repository_root = Path.cwd().resolve(strict=True).as_posix()
                self.assertFalse(
                    any(
                        repository_root in item
                        for item in observation.invocation_argv
                    )
                )
        self.assertTrue(self.store.contains(self.manifest.payload_digest))
        self.assertEqual(
            self.store.get(self.manifest.payload_digest),
            self.manifest.to_bytes(),
        )
        retained_files = tuple(
            path
            for root in (
                self.store.layout.objects,
                self.store.layout.quarantine,
            )
            for path in root.rglob("*")
            if path.is_file()
        )
        self.assertTrue(retained_files)
        self.assertTrue(
            all(self.auth_secret not in path.read_bytes() for path in retained_files)
        )

    def test_factory_reconstructs_from_cas_and_rejects_drift(self) -> None:
        action, _resolved = self._action()
        reopened = ProposedResearchAction(action.binding, action.envelope)

        executor = self.factory(reopened, self.store)
        self.assertIsNotNone(executor)

        bounded_network_action, _ = self._action(max_network_requests=7)
        self.assertIsNotNone(self.factory(bounded_network_action, self.store))

        different_model_action, _ = self._action(model="gpt-5.6-terra")
        with self.assertRaisesRegex(
            SpiderLiveCodexBoundaryError,
            "model differs",
        ):
            self.factory(different_model_action, self.store)

        empty_store = FilesystemContentAddressedStore(self.root / "empty-store")
        with self.assertRaisesRegex(
            SpiderLiveCodexBoundaryError,
            "absent from the ordinary CAS",
        ):
            self.factory(action, empty_store)

    def test_configuration_rejects_unsafe_paths_or_auth_home(self) -> None:
        symlink = self.bin_root / "codex-link"
        symlink.symlink_to(self.fake_codex)
        with self.assertRaisesRegex(
            SpiderLiveCodexBoundaryError,
            "symbolic link",
        ):
            self._config(codex_executable=symlink)

        with self.assertRaises(SpiderLiveCodexBoundaryError):
            self._config(
                read_only_runtime_roots=(Path("/usr"), Path("/usr/bin"))
            )

        extra = self.codex_home / "config.toml"
        extra.write_text("model = 'ambient'\n", encoding="utf-8")
        extra.chmod(0o600)
        with self.assertRaisesRegex(
            SpiderLiveCodexBoundaryError,
            "auth-only surface",
        ):
            self._config()

    def test_factory_detects_executable_drift_after_profile_capture(self) -> None:
        action, _resolved = self._action()
        self.fake_codex.write_text(FAKE_CODEX + "\n# drift\n", encoding="utf-8")
        self.fake_codex.chmod(0o755)

        with self.assertRaisesRegex(
            SpiderLiveCodexBoundaryError,
            "deployment boundary changed",
        ):
            self.factory(action, self.store)

    def test_factory_detects_non_executable_runtime_drift(self) -> None:
        action, _resolved = self._action()
        runtime_file = self.bin_root / "runtime-tool"
        runtime_file.write_bytes(b"runtime-v1\n")
        runtime_file.chmod(0o755)
        runtime_roots = tuple(
            sorted((*self.runtime_roots, runtime_file), key=lambda item: item.as_posix())
        )
        config = self._config(read_only_runtime_roots=runtime_roots)
        manifest = config.manifest()
        factory = SpiderLiveCodexExecutorFactory(
            config,
            expected_boundary_profile=manifest.boundary_profile,
        )

        runtime_file.write_bytes(b"runtime-v2\n")
        runtime_file.chmod(0o755)

        with self.assertRaisesRegex(
            SpiderLiveCodexBoundaryError,
            "deployment boundary changed",
        ):
            factory(action, self.store)

    def test_manifest_parser_rejects_noncanonical_or_changed_constants(self) -> None:
        with self.assertRaises(SpiderLiveCodexBoundaryError):
            SpiderLiveCodexBoundaryManifest.from_bytes(
                self.manifest.to_bytes() + b"\n"
            )
        changed = self.manifest.to_dict()
        changed["filesystem_isolation"] = "scratch_cwd"
        with self.assertRaises(SpiderLiveCodexBoundaryError):
            SpiderLiveCodexBoundaryManifest.from_bytes(
                json.dumps(
                    changed,
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            )


if __name__ == "__main__":
    unittest.main()
