from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import tomllib
import unittest
from unittest.mock import patch

from tools.proofgraph_doctor import (
    CALIBRATION_EXECUTOR_AUTHORITY_DIGEST,
    CALIBRATION_LEAN_EXECUTABLE_DIGEST,
    CALIBRATION_PYTHON_EXECUTABLE_DIGEST,
    DOCTOR_TYPE,
    MINIMUM_PYTHON,
    LEAN_ROLE_RUNTIME_COMPILER_ENV,
    SUPPORTED_PROFILES,
    _bubblewrap_check,
    _lean_role_runtime_compiler_check,
    build_report,
    collect_checks,
)


ROOT = Path(__file__).resolve().parents[1]


class DevelopmentDoctorTests(unittest.TestCase):
    def test_package_and_doctor_require_the_same_python_floor(self) -> None:
        metadata = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(MINIMUM_PYTHON, (3, 14))
        self.assertEqual(metadata["project"]["requires-python"], ">=3.14")

    def test_exact_calibration_profile_matches_frozen_evidence(self) -> None:
        toolchain = json.loads(
            (
                ROOT
                / "problems/generated_gf2_campaign_calibration/positive/toolchain.lock.json"
            ).read_bytes()
        )
        self.assertEqual(
            toolchain["python_executable_digest"],
            CALIBRATION_PYTHON_EXECUTABLE_DIGEST,
        )

        validator_lock = json.loads(
            (
                ROOT
                / "problems/ramsey_r33_calibration/validator_implementations.lock.json"
            ).read_bytes()
        )
        lean_digests = {
            command["executable_digest"]
            for command in validator_lock["command_specs"]
            if command["executable_alias"] == "lean"
        }
        self.assertEqual(lean_digests, {CALIBRATION_LEAN_EXECUTABLE_DIGEST})

        verifier = (ROOT / "tools/verify_generated_gf2_result.py").read_text(
            encoding="utf-8"
        )
        authorities = set(re.findall(r"sha256:[0-9a-f]{64}", verifier))
        self.assertIn(CALIBRATION_EXECUTOR_AUTHORITY_DIGEST, authorities)

        dockerfile = (ROOT / "tools/calibration/Dockerfile").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            "ubuntu:26.04@sha256:"
            "889d056d5c6c0bfb55789ff3710681d68e50713cb562d2196dc07110599c7a6f",
            dockerfile,
        )
        self.assertIn(
            CALIBRATION_PYTHON_EXECUTABLE_DIGEST.removeprefix("sha256:"),
            dockerfile,
        )
        self.assertIn(
            CALIBRATION_LEAN_EXECUTABLE_DIGEST.removeprefix("sha256:"),
            dockerfile,
        )

        report = build_report(("calibration-exact",))
        self.assertEqual(report["required_profiles"], ["calibration-exact"])
        required_names = {
            item["name"] for item in report["checks"] if item["required"]
        }
        self.assertTrue(
            {
                "calibration-python-executable",
                "calibration-executor-authority",
                "calibration-lean-executable",
            }.issubset(required_names)
        )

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
        linux_job = workflow.split("  linux-sandbox:\n", maxsplit=1)[1].split(
            "  lean:\n", maxsplit=1
        )[0]
        self.assertIn("apparmor-profiles", linux_job)
        self.assertIn("bwrap-userns-restrict", linux_job)
        self.assertIn("apparmor_parser --replace", linux_job)
        self.assertNotIn("apparmor_restrict_unprivileged_userns=0", linux_job)


if __name__ == "__main__":
    unittest.main()
