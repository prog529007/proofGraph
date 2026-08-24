from __future__ import annotations

import os
from pathlib import Path
import subprocess
from unittest.mock import patch
import tempfile
import tomllib
import unittest

from tools.proofgraph_doctor import (
    DOCTOR_TYPE,
    LEAN_ROLE_RUNTIME_COMPILER_ENV,
    SUPPORTED_PROFILES,
    _bubblewrap_check,
    _lean_role_runtime_compiler_check,
    build_report,
    collect_checks,
)


class DevelopmentDoctorTests(unittest.TestCase):
    def test_check_names_are_unique_and_profile_references_are_closed(self) -> None:
        checks = collect_checks()
        names = tuple(item.name for item in checks)
        self.assertEqual(names, tuple(sorted(set(names))))
        self.assertTrue(
            all(set(item.profiles).issubset(SUPPORTED_PROFILES) for item in checks)
        )

    def test_portable_profile_is_available_in_the_unit_test_environment(self) -> None:
        report = build_report(("portable",))
        self.assertEqual(report["type"], DOCTOR_TYPE)
        self.assertEqual(report["required_profiles"], ["portable"])
        self.assertTrue(report["ok"], report)
        self.assertIn("portable", report["available_profiles"])
        required = [item for item in report["checks"] if item["required"]]
        self.assertTrue(required)
        self.assertTrue(all(item["available"] for item in required))

    def test_lean_role_compiler_must_be_an_exact_resolved_executable(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-doctor-compiler-") as raw:
            root = Path(raw).resolve(strict=True)
            compiler = root / "compiler"
            compiler.write_bytes(b"#!/bin/sh\nexit 0\n")
            compiler.chmod(0o700)
            with patch.dict(
                os.environ,
                {LEAN_ROLE_RUNTIME_COMPILER_ENV: compiler.as_posix()},
            ):
                available = _lean_role_runtime_compiler_check()
            self.assertTrue(available.available, available)
            self.assertIn("lean", available.profiles)
            self.assertIn(compiler.as_posix(), available.detail)

            alias = root / "compiler-alias"
            alias.symlink_to(compiler)
            with patch.dict(
                os.environ,
                {LEAN_ROLE_RUNTIME_COMPILER_ENV: alias.as_posix()},
            ):
                rejected = _lean_role_runtime_compiler_check()
            self.assertFalse(rejected.available)

            compiler.chmod(0o722)
            with patch.dict(
                os.environ,
                {LEAN_ROLE_RUNTIME_COMPILER_ENV: compiler.as_posix()},
            ):
                writable = _lean_role_runtime_compiler_check()
            self.assertFalse(writable.available)

    def test_lean_ci_resolves_compiler_and_stages_portable_fixtures(self) -> None:
        root = Path(__file__).resolve().parents[1]
        makefile = (root / "Makefile").read_text(encoding="utf-8")
        self.assertIn(
            "check-lean: bootstrap-spider-universal-fixtures\n",
            makefile,
        )

        workflow = (
            root / ".github" / "workflows" / "framework-hardening.yml"
        ).read_text(encoding="utf-8")
        lean_job = workflow.split("  lean:\n", maxsplit=1)[1]
        selection = 'compiler="$(command -v gcc)"'
        resolution = 'compiler="$(readlink -f "$compiler")"'
        export = "PROOFGRAPH_LEAN_ROLE_RUNTIME_COMPILER=%s"
        self.assertIn(selection, lean_job)
        self.assertIn(resolution, lean_job)
        self.assertIn('test ! -L "$compiler"', lean_job)
        self.assertIn(export, lean_job)
        self.assertLess(lean_job.index(export), lean_job.index("make check-lean"))

    def test_bubblewrap_check_requires_an_operational_namespace(self) -> None:
        with patch(
            "tools.proofgraph_doctor.shutil.which",
            return_value=None,
        ):
            missing = _bubblewrap_check()
        self.assertFalse(missing.available)
        self.assertIn("unavailable", missing.detail)

        succeeded = subprocess.CompletedProcess(
            args=("/usr/bin/bwrap",),
            returncode=0,
            stdout="",
            stderr="",
        )
        with (
            patch(
                "tools.proofgraph_doctor.shutil.which",
                return_value="/usr/bin/bwrap",
            ),
            patch(
                "tools.proofgraph_doctor.subprocess.run",
                return_value=succeeded,
            ) as run,
        ):
            available = _bubblewrap_check()
        self.assertTrue(available.available)
        self.assertEqual(available.detail, "namespace probe succeeded")
        self.assertIn("--unshare-all", run.call_args.args[0])

        failed = subprocess.CompletedProcess(
            args=("/usr/bin/bwrap",),
            returncode=1,
            stdout="",
            stderr="bwrap: user namespace denied\n",
        )
        with (
            patch(
                "tools.proofgraph_doctor.shutil.which",
                return_value="/usr/bin/bwrap",
            ),
            patch(
                "tools.proofgraph_doctor.subprocess.run",
                return_value=failed,
            ),
        ):
            rejected = _bubblewrap_check()
        self.assertFalse(rejected.available)
        self.assertIn("user namespace denied", rejected.detail)

    def test_linux_ci_loads_the_narrow_bubblewrap_apparmor_profile(self) -> None:
        workflow = (
            Path(__file__).resolve().parents[1]
            / ".github"
            / "workflows"
            / "framework-hardening.yml"
        ).read_text(encoding="utf-8")
        lean_job = workflow.split("  lean:\n", maxsplit=1)[1].split(
            "  lean-linux:\n", maxsplit=1
        )[0]
        sections = {
            "linux-sandbox": workflow.split(
                "  linux-sandbox:\n", maxsplit=1
            )[1].split("  lean:\n", maxsplit=1)[0],
            "lean-linux": workflow.split(
                "  lean-linux:\n", maxsplit=1
            )[1].split("  cubic3dc-solver:\n", maxsplit=1)[0],
            "cubic3dc-solver": workflow.split(
                "  cubic3dc-solver:\n", maxsplit=1
            )[1],
        }
        for name, job in sections.items():
            with self.subTest(job=name):
                self.assertIn("apparmor-profiles", job)
                self.assertIn("bwrap-userns-restrict", job)
                self.assertIn("apparmor_parser --replace", job)
                self.assertNotIn(
                    "apparmor_restrict_unprivileged_userns=0", job
                )
        for name, job in (
            ("lean", lean_job),
            ("lean-linux", sections["lean-linux"]),
            ("cubic3dc-solver", sections["cubic3dc-solver"]),
        ):
            with self.subTest(lean_filesystem_layout=name):
                self.assertIn(
                    "Stage production Lean filesystem layout",
                    job,
                )
                self.assertIn("/root/.elan/toolchains", job)
                self.assertIn("/usr/local/bin/lake", job)

    def test_performance_ramsey_lane_preserves_historical_package_locks(self) -> None:
        makefile = (
            Path(__file__).resolve().parents[1] / "Makefile"
        ).read_text(encoding="utf-8")
        ramsey_targets = makefile.split(
            "RAMSEY_PERFORMANCE_TESTS :=", maxsplit=1
        )[1].split("LEAN_TEST_MODULES :=", maxsplit=1)[0]
        for selected in (
            "RamseyWireModelTests",
            "RamseySemanticsAndCNFTests",
            "RamseyCanonicalizationDifferentialTests",
            "RamseyCoverageTests",
            "RamseyBoundaryTests",
        ):
            with self.subTest(ramsey_target=selected):
                self.assertIn(selected, ramsey_targets)
        self.assertIn("test_existing_c5_package_bytes_remain_frozen", ramsey_targets)
        self.assertNotIn(
            "test_existing_c5_package_lock_remains_current", ramsey_targets
        )
        for relative in (
            "test_ramsey_r33_calibration.py",
            "test_ramsey_r33_domain.py",
            "test_ramsey_r33_package_semantics.py",
            "test_ramsey_r33_refutation.py",
        ):
            with self.subTest(explicit_historical_generator_check=relative):
                source = (Path(__file__).resolve().parent / relative).read_text(
                    encoding="utf-8"
                )
                self.assertIn(
                    "PROOFGRAPH_CHECK_HISTORICAL_C5_GENERATOR", source
                )

    def test_cubic3dc_solver_ci_uses_exact_floor_compatible_wheels(self) -> None:
        root = Path(__file__).resolve().parents[1]
        project = tomllib.loads(
            (root / "pyproject.toml").read_text(encoding="utf-8")
        )
        self.assertEqual(
            project["project"]["optional-dependencies"]["cubic3dc-solver"],
            ["numpy==2.4.4", "scipy==1.17.1"],
        )
        workflow = (
            root / ".github" / "workflows" / "framework-hardening.yml"
        ).read_text(encoding="utf-8")
        solver_job = workflow.split(
            "  cubic3dc-solver:\n", maxsplit=1
        )[1]
        self.assertIn("--only-binary=:all:", solver_job)
        self.assertIn("make check-cubic3dc-solver", solver_job)


if __name__ == "__main__":
    unittest.main()
