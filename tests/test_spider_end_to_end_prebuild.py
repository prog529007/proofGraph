from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_spider_research import end_to_end_prebuild
from proofgraph_spider_research.end_to_end_prebuild import (
    SpiderLeanPrebuildError,
    SpiderLeanPrebuildOutputError,
    SpiderLeanPrebuildProcessError,
    SpiderLeanPrebuildTimeoutError,
    run_spider_lean_clean_prebuild,
)
from proofgraph_spider_research.end_to_end_sources import (
    SPIDER_LEAN_CACHE_BUILD_COMMAND,
)


ROOT_LAKEFILE = b'''name = "ProofGraphSpiderUniversal"
version = "0.1.0"
defaultTargets = ["ProofGraphSpiderUniversal"]
weakLeanArgs = ["-j", "1"]

[[require]]
name = "ProofGraphSpiders"
path = "spider_pack"

[[lean_lib]]
name = "ProofGraphSpiderUniversal"
srcDir = "lean"
'''
CORE_LAKEFILE = b'''name = "ProofGraphSpiders"
version = "0.1.0"
defaultTargets = ["ProofGraphSpiders"]
weakLeanArgs = ["-j", "1"]

[[lean_lib]]
name = "ProofGraphSpiders"
srcDir = "lean"
'''
TOOLCHAIN = b"leanprover/lean4:v4.32.2\n"
MANIFEST = canonical_json_bytes(
    {
        "fixedToolchain": False,
        "lakeDir": ".lake",
        "name": "ProofGraphSpiderUniversal",
        "packages": [
            {
                "configFile": "lakefile.toml",
                "dir": "spider_pack",
                "inherited": False,
                "manifestFile": "lake-manifest.json",
                "name": "ProofGraphSpiders",
                "scope": "",
                "type": "path",
            }
        ],
        "packagesDir": ".lake/packages",
        "version": "1.2.0",
    }
)


def _write(root: Path, relative: str, payload: bytes) -> None:
    path = root.joinpath(*relative.split("/"))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)


def _staging(root: Path) -> Path:
    staging = root / "staging"
    staging.mkdir()
    files = {
        "lake-manifest.json": MANIFEST,
        "lakefile.toml": ROOT_LAKEFILE,
        "lean-toolchain": TOOLCHAIN,
        "lean/ProofGraphSpiderUniversal.lean": b"-- aggregate\n",
        "lean/ProofGraphSpiderUniversal/FourTwosGoal.lean": b"-- goal\n",
        "spider_pack/lakefile.toml": CORE_LAKEFILE,
        "spider_pack/lean-toolchain": TOOLCHAIN,
        "spider_pack/lean/ProofGraphSpiders.lean": b"-- core\n",
        # These two make the full required directory inventory explicit.
        "spider_pack/lean/ProofGraphSpiders/Spider.lean": b"-- spider\n",
        "lean/ProofGraphSpiderUniversal/WaleckiCuts.lean": b"-- route\n",
    }
    for relative, payload in files.items():
        _write(staging, relative, payload)
    return staging


def _fake_script(root: Path, body: str) -> Path:
    script = root / "fake_prebuild.py"
    script.write_text(
        "from pathlib import Path\n"
        "import json\n"
        "import os\n"
        "import sys\n"
        "import time\n"
        + body,
        encoding="utf-8",
    )
    return script


class SpiderLeanCleanPrebuildTests(unittest.TestCase):
    def _run_fake(
        self,
        staging: Path,
        script: Path,
    ):
        real_popen = subprocess.Popen
        calls = []

        def launch(command, **kwargs):
            calls.append((command, kwargs))
            return real_popen((sys.executable, str(script)), **kwargs)

        with patch.object(end_to_end_prebuild.subprocess, "Popen", side_effect=launch):
            result = run_spider_lean_clean_prebuild(staging)
        return result, calls

    def test_success_uses_fixed_command_closed_stdin_and_sealed_environment(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            staging = _staging(root)
            script = _fake_script(
                root,
                "Path('.lake/build').mkdir(parents=True)\n"
                "probe = {\n"
                "  'cwd': os.getcwd(),\n"
                "  'environment': dict(os.environ),\n"
                "  'stdin': sys.stdin.buffer.read().decode('ascii'),\n"
                "}\n"
                "Path('.lake/build/prebuild-probe.json').write_text(\n"
                "  json.dumps(probe, sort_keys=True), encoding='utf-8')\n"
                "print('bounded stdout')\n"
                "print('bounded stderr', file=sys.stderr)\n",
            )
            hostile = {
                "AWS_SECRET_ACCESS_KEY": "must-not-cross",
                "GITHUB_TOKEN": "must-not-cross",
                "LEAN_NUM_THREADS": "99",
                "SSH_AUTH_SOCK": "/secret/socket",
            }
            with patch.dict(os.environ, hostile, clear=False):
                result, calls = self._run_fake(staging, script)
            probe = json.loads(
                (staging / ".lake/build/prebuild-probe.json").read_text()
            )

        self.assertIsNone(result)
        self.assertEqual(len(calls), 1)
        command, kwargs = calls[0]
        self.assertEqual(command, SPIDER_LEAN_CACHE_BUILD_COMMAND)
        self.assertEqual(kwargs["cwd"], staging)
        self.assertIs(kwargs["stdin"], subprocess.DEVNULL)
        self.assertIs(kwargs["stdout"], subprocess.PIPE)
        self.assertIs(kwargs["stderr"], subprocess.PIPE)
        self.assertIs(kwargs["start_new_session"], True)
        self.assertIs(kwargs["close_fds"], True)
        self.assertIs(kwargs["shell"], False)
        self.assertEqual(probe["cwd"], str(staging))
        self.assertEqual(probe["stdin"], "")
        expected_environment = {
            "HOME",
            "LANG",
            "LC_ALL",
            "PATH",
            "PYTHONHASHSEED",
            "TZ",
        }
        if Path("/root/.elan").is_dir() and not Path("/root/.elan").is_symlink():
            expected_environment.add("ELAN_HOME")
        self.assertEqual(set(probe["environment"]), expected_environment)
        self.assertNotIn("LEAN_NUM_THREADS", probe["environment"])
        self.assertEqual(probe["environment"]["HOME"], "/nonexistent")

    def test_nonzero_exit_is_typed_and_does_not_expose_streams(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            staging = _staging(root)
            script = _fake_script(
                root,
                "print('credential-looking-stdout')\n"
                "print('credential-looking-stderr', file=sys.stderr)\n"
                "raise SystemExit(7)\n",
            )
            with self.assertRaises(SpiderLeanPrebuildProcessError) as raised:
                self._run_fake(staging, script)

        error = raised.exception
        self.assertEqual(error.exit_code, 7)
        self.assertGreater(error.stdout_size_bytes, 0)
        self.assertGreater(error.stderr_size_bytes, 0)
        self.assertTrue(error.stdout_digest.startswith("sha256:"))
        self.assertNotIn("credential-looking", str(error))
        self.assertNotIn(str(staging), str(error))

    def test_timeout_kills_process_group_and_is_typed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            staging = _staging(root)
            script = _fake_script(root, "print('started', flush=True)\ntime.sleep(60)\n")
            started = time.monotonic()
            with patch.object(
                end_to_end_prebuild,
                "SPIDER_LEAN_PREBUILD_TIMEOUT_SECONDS",
                0.05,
            ):
                with self.assertRaises(SpiderLeanPrebuildTimeoutError) as raised:
                    self._run_fake(staging, script)
            elapsed = time.monotonic() - started

        self.assertLess(elapsed, 2)
        self.assertEqual(raised.exception.timeout_seconds, 0.05)
        self.assertGreater(raised.exception.stdout_size_bytes, 0)

    def test_stream_overflow_is_killed_and_typed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            staging = _staging(root)
            script = _fake_script(
                root,
                "os.write(sys.stdout.fileno(), b'x' * 8192)\ntime.sleep(60)\n",
            )
            with patch.object(
                end_to_end_prebuild,
                "SPIDER_LEAN_PREBUILD_MAX_STDOUT_BYTES",
                64,
            ):
                with self.assertRaises(SpiderLeanPrebuildOutputError) as raised:
                    self._run_fake(staging, script)

        self.assertEqual(raised.exception.stdout_size_bytes, 64)
        self.assertEqual(
            raised.exception.stdout_digest,
            sha256_digest(b"x" * 64),
        )

    def test_refuses_unsafe_roots_links_repository_data_and_config_drift(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            staging = _staging(root)
            with self.assertRaisesRegex(SpiderLeanPrebuildError, "exact Path"):
                run_spider_lean_clean_prebuild(str(staging))  # type: ignore[arg-type]
            relative = Path(os.path.relpath(staging))
            with self.assertRaisesRegex(SpiderLeanPrebuildError, "absolute"):
                run_spider_lean_clean_prebuild(relative)

        for mutation, diagnostic in (
            (
                lambda staging: (staging / ".git").mkdir(),
                "ambient repository data",
            ),
            (
                lambda staging: (staging / "lakefile.toml").write_bytes(
                    ROOT_LAKEFILE.replace(b'["-j", "1"]', b'["-j", "2"]')
                ),
                "root lakefile",
            ),
            (
                lambda staging: (
                    (staging / "lean/ProofGraphSpiderUniversal/FourTwosGoal.lean").unlink(),
                    (staging / "lean/ProofGraphSpiderUniversal/FourTwosGoal.lean").symlink_to(
                        "WaleckiCuts.lean"
                    ),
                ),
                "unsafe required path",
            ),
        ):
            with self.subTest(diagnostic=diagnostic):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    staging = _staging(root)
                    mutation(staging)
                    with self.assertRaisesRegex(SpiderLeanPrebuildError, diagnostic):
                        run_spider_lean_clean_prebuild(staging)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            staging = _staging(root)
            alias = root / "alias"
            alias.symlink_to(staging, target_is_directory=True)
            with self.assertRaisesRegex(SpiderLeanPrebuildError, "symbolic link"):
                run_spider_lean_clean_prebuild(alias)

    def test_spawn_failure_is_typed_and_command_is_not_shell_wrapped(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            staging = _staging(Path(temporary))
            with patch.object(
                end_to_end_prebuild.subprocess,
                "Popen",
                side_effect=FileNotFoundError("injected"),
            ) as popen:
                with self.assertRaises(SpiderLeanPrebuildProcessError) as raised:
                    run_spider_lean_clean_prebuild(staging)

        self.assertIsNone(raised.exception.exit_code)
        args, kwargs = popen.call_args
        self.assertEqual(args, (SPIDER_LEAN_CACHE_BUILD_COMMAND,))
        self.assertIs(kwargs["shell"], False)
        self.assertNotIn("injected", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
