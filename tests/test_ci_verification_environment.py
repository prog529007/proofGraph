"""Regression tests for the authority-inert hosted-CI boundary."""

from __future__ import annotations

from pathlib import Path
import os
import platform
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from tools import check_ci_verification_environment as preflight
from tools import relocate_ci_python


def _directory_metadata(*, mode: int = 0o755, owner: int | None = None):
    return SimpleNamespace(
        st_mode=mode | 0o040000,
        st_uid=os.geteuid() if owner is None else owner,
        st_dev=1,
        st_ino=1,
    )


class CIEnvironmentPreflightTests(unittest.TestCase):
    def test_relocation_only_rebases_exact_source_prefix_entries(self) -> None:
        source, target = Path("/cache/python"), Path("/protected/python")
        for original, expected in (
            ("/cache/python/lib", "/protected/python/lib"),
            ("/cache/python-extra/lib", "/cache/python-extra/lib"),
            ("$ORIGIN/../lib", "$ORIGIN/../lib"),
            ("/usr/lib", "/usr/lib"),
            ("libpython3.14.so.1.0", "libpython3.14.so.1.0"),
        ):
            with self.subTest(original=original):
                self.assertEqual(
                    relocate_ci_python.rebased_path(original, source, target), expected
                )

    def test_relocation_rewrites_rpath_and_absolute_needed_not_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw).resolve()
            source, target = root / "source", root / "copy"
            source.mkdir()
            target.mkdir()
            elf = target / "python"
            header = bytearray(20)
            header[:6] = b"\x7fELF\x02\x01"
            header[16] = 3
            elf.write_bytes(header)
            (target / "alias").symlink_to(elf)
            (target / "script.py").write_text("pass")

            def run(command, **kwargs):
                output = ""
                if command[1] == "--print-rpath":
                    output = f"{source}/lib:$ORIGIN/../lib:/usr/lib\n"
                elif command[1] == "--print-needed":
                    output = f"{source}/lib/libpython.so\nlibc.so.6\n"
                return subprocess.CompletedProcess(command, 0, output)

            with mock.patch.object(subprocess, "run", side_effect=run) as patched:
                self.assertEqual(relocate_ci_python.relocate(source, target, Path("/patchelf")), 1)
            commands = [call.args[0] for call in patched.call_args_list]
            self.assertIn(("/patchelf", "--set-rpath", f"{target}/lib:$ORIGIN/../lib:/usr/lib", str(elf)), commands)
            self.assertIn(("/patchelf", "--replace-needed", f"{source}/lib/libpython.so", f"{target}/lib/libpython.so", str(elf)), commands)
            with self.assertRaisesRegex(ValueError, "disjoint"):
                relocate_ci_python.relocate(source, source, Path("/patchelf"))

    def test_trusted_chain_rejects_a_world_writable_ancestor(self) -> None:
        selected = Path("/runner/work/private")

        def metadata(path: Path):
            mode = 0o777 if path == Path("/runner/work") else 0o755
            return _directory_metadata(mode=mode)

        with (
            mock.patch.object(
                preflight,
                "_canonical_directory",
                return_value=selected,
            ),
            mock.patch.object(Path, "lstat", autospec=True, side_effect=metadata),
            self.assertRaisesRegex(
                preflight.CIEnvironmentPreflightError,
                "group/world-writable directory",
            ),
        ):
            preflight._trusted_directory_chain(selected, label="fixture")

    def test_private_tmp_must_be_explicit_current_user_mode_0700(self) -> None:
        selected = Path("/runner/work/private")
        environment = {
            "TMPDIR": selected.as_posix(),
            "PROOFGRAPH_CI_PRIVATE_TMPDIR": selected.as_posix(),
        }
        with (
            mock.patch.dict(os.environ, environment, clear=True),
            mock.patch.object(
                preflight,
                "_trusted_directory_chain",
                return_value=[],
            ),
            mock.patch.object(
                Path,
                "lstat",
                autospec=True,
                return_value=_directory_metadata(mode=0o770),
            ),
            self.assertRaisesRegex(
                preflight.CIEnvironmentPreflightError,
                "current-user-owned mode-0700",
            ),
        ):
            preflight._inspect_private_tmp()

    def test_protected_runtime_chain_rejects_a_runner_owned_ancestor(self) -> None:
        selected = Path("/usr/local/lib/protected-python")

        def metadata(path: Path):
            owner = 1000 if path == Path("/usr/local/lib") else 0
            return _directory_metadata(owner=owner)

        with (
            mock.patch.object(
                preflight,
                "_canonical_directory",
                return_value=selected,
            ),
            mock.patch.object(Path, "lstat", autospec=True, side_effect=metadata),
            self.assertRaisesRegex(
                preflight.CIEnvironmentPreflightError,
                "untrusted owner",
            ),
        ):
            preflight._trusted_directory_chain(
                selected,
                label="protected runtime",
                trusted_uids=frozenset({0}),
            )

    def test_report_is_explicitly_authority_inert(self) -> None:
        executable = Path(os.path.realpath(os.sys.executable))
        with (
            mock.patch.object(platform, "system", return_value="FixtureOS"),
            mock.patch.object(platform, "machine", return_value="fixture-arch"),
            mock.patch.object(
                preflight,
                "_inspect_private_tmp",
                return_value=(Path("/fixture/tmp"), []),
            ),
        ):
            report = preflight.build_preflight_report(
                expected_system="FixtureOS",
                expected_machine="fixture-arch",
                protected_python_root=None,
            )
        self.assertEqual(report["authority_effect"], "none")
        self.assertEqual(report["purpose"], "authority-inert-ci-regression")
        self.assertEqual(report["python"]["executable"], executable.as_posix())

    def test_workflow_stages_real_boundaries_without_waiving_failures(self) -> None:
        root = Path(__file__).resolve().parents[1]
        workflow = (
            root / ".github" / "workflows" / "framework-hardening.yml"
        ).read_text(encoding="utf-8")
        package = workflow.split(
            "  package-entry-points:\n", maxsplit=1
        )[1].split("  portable:\n", maxsplit=1)[0]
        portable = workflow.split("  portable:\n", maxsplit=1)[1].split(
            "  darwin:\n", maxsplit=1
        )[0]
        darwin = workflow.split("  darwin:\n", maxsplit=1)[1].split(
            "  browser:\n", maxsplit=1
        )[0]
        linux_x86 = workflow.split(
            "  linux-v2-experimental:\n", maxsplit=1
        )[1].split("  linux-v2-arm64-experimental:\n", maxsplit=1)[0]
        linux_arm = workflow.split(
            "  linux-v2-arm64-experimental:\n", maxsplit=1
        )[1].split("  lean:\n", maxsplit=1)[0]

        for name, job in (
            ("portable", portable),
            ("darwin", darwin),
            ("linux-x86", linux_x86),
            ("linux-arm", linux_arm),
        ):
            with self.subTest(private_tmp=name):
                self.assertIn("prepare_ci_verification_environment.sh", job)
                self.assertIn("check_ci_verification_environment.py", job)
        for name, job in (
            ("linux-x86", linux_x86),
            ("linux-arm", linux_arm),
        ):
            with self.subTest(protected_python=name):
                self.assertIn("--protect-python", job)
                self.assertIn("--protected-python-root", job)
        self.assertNotIn("--protect-python", portable)
        self.assertNotIn("--protect-python", darwin)
        self.assertNotIn("continue-on-error", workflow)
        setup_python_count = workflow.count("uses: actions/setup-python@v5")
        self.assertGreater(setup_python_count, 0)
        self.assertEqual(
            workflow.count('python-version: "3.14"'),
            setup_python_count,
        )
        self.assertIn('python-version: "3.14"', package)
        self.assertIn("make check-package-entry-points", package)
        self.assertIn('python-version: "3.14"', portable)
        self.assertIn("make check-portable", portable)

        staging = (
            root / "tools" / "prepare_ci_verification_environment.sh"
        ).read_text(encoding="utf-8")
        self.assertIn("sudo chown -R root:root", staging)
        self.assertIn("sudo chmod -R go-w", staging)
        self.assertIn("LD_LIBRARY_PATH=%s", staging)
        self.assertIn("authority-inert", staging)
        self.assertIn("relocate_ci_python.py", staging)
        self.assertIn("env -i HOME=/nonexistent", staging)
        self.assertIn("path.is_relative_to(root)", staging)

        historical = workflow.split("  historical-runtime:\n", maxsplit=1)[1].split(
            "  browser:\n", maxsplit=1
        )[0]
        self.assertLess(
            historical.index("build_historical_ci_python.sh"),
            historical.index("make check-historical-runtime-linux"),
        )
        builder = (root / "tools" / "build_historical_ci_python.sh").read_text()
        self.assertIn("sha256sum --check", builder)
        self.assertIn("--prefix=/usr --disable-shared", builder)
        self.assertIn('DESTDIR="$build_root/stage"', builder)
        self.assertIn('ln -s python3.14', builder)
        self.assertIn('ctypes.CDLL("libseccomp.so.2")', builder)
        self.assertNotIn("sudo ", builder)

        preflight_source = (
            root / "tools" / "check_ci_verification_environment.py"
        ).read_text(encoding="utf-8")
        self.assertIn('Path("/proc/self/maps")', preflight_source)
        self.assertIn("loaded_libpython", preflight_source)

    def test_portable_make_target_never_defaults_fixtures_to_tmp(self) -> None:
        makefile = (Path(__file__).resolve().parents[1] / "Makefile").read_text(
            encoding="utf-8"
        )
        target = makefile.split("check-portable:", maxsplit=1)[1].split(
            "\ncheck-python-version:", maxsplit=1
        )[0]
        self.assertIn(
            'unresolved_temporary_parent="$${TMPDIR:-$$(pwd -P)}"', target
        )
        self.assertIn("Path(sys.argv[1]).resolve(strict=True)", target)
        self.assertIn(
            'mktemp -d "$$temporary_parent/proofgraph-portable.XXXXXX"', target
        )
        self.assertNotIn("$${TMPDIR:-/tmp}", target)
        self.assertIn('TMPDIR="$$temporary"', target)

    def test_linux_native_regressions_are_mandatory_in_both_v2_lanes(self) -> None:
        makefile = (Path(__file__).resolve().parents[1] / "Makefile").read_text(
            encoding="utf-8"
        )
        native = makefile.split(
            "LINUX_V2_NATIVE_REGRESSION_TEST_MODULES :=", maxsplit=1
        )[1].split("DARWIN_V2_DEVELOPER_DIR", maxsplit=1)[0]
        self.assertIn("tests.test_executor_v2", native)
        self.assertIn(
            "tests.test_verification_native_linux_runtime_closure_v2",
            native,
        )
        for start, end in (
            ("check-linux-v2-experimental:", "check-linux-v2-arm64-experimental:"),
            ("check-linux-v2-arm64-experimental:", "check-linux-v2-live-qualification:"),
        ):
            with self.subTest(target=start):
                target = makefile.split(start, maxsplit=1)[1].split(
                    end, maxsplit=1
                )[0]
                self.assertIn("$(LINUX_V2_NATIVE_REGRESSION_TEST_MODULES)", target)
                self.assertIn("PROOFGRAPH_REQUIRE_LINUX_V2_NATIVE_PROBE=1", target)


if __name__ == "__main__":
    unittest.main()
