from __future__ import annotations

import json
from pathlib import Path
import re
import tomllib
import unittest

from tools.proofgraph_doctor import (
    CALIBRATION_EXECUTOR_AUTHORITY_DIGEST,
    CALIBRATION_LEAN_EXECUTABLE_DIGEST,
    CALIBRATION_PYTHON_EXECUTABLE_DIGEST,
    DOCTOR_TYPE,
    MINIMUM_PYTHON,
    SUPPORTED_PROFILES,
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


if __name__ == "__main__":
    unittest.main()
