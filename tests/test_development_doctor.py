from __future__ import annotations

import os
from pathlib import Path
import subprocess
from unittest.mock import patch
import tempfile
import tomllib
import unittest

from tools import proofgraph_doctor
from tools.proofgraph_doctor import (
    DOCTOR_TYPE,
    LEAN_ROLE_RUNTIME_COMPILER_ENV,
    SUPPORTED_PROFILES,
    _PROFILE_CHECKS,
    _authenticated_verifier_appliance_bridge_check,
    _bubblewrap_check,
    _linux_checks,
    _linux_execution_mode_check,
    _mac_checks,
    _lean_role_runtime_compiler_check,
    _production_lean_layout_check,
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

    def test_new_host_profiles_have_closed_explicit_requirements(self) -> None:
        self.assertIn("mac-controller", SUPPORTED_PROFILES)
        self.assertIn("linux-verifier-appliance", SUPPORTED_PROFILES)
        self.assertIn("mac-production-host", SUPPORTED_PROFILES)
        self.assertIn(
            "native-verifier-disabled",
            _PROFILE_CHECKS["mac-controller"],
        )
        self.assertIn(
            "production-lean-layout",
            _PROFILE_CHECKS["linux-verifier-appliance"],
        )
        self.assertIn(
            "appliance-runtime-prerequisites",
            _PROFILE_CHECKS["linux-verifier-appliance"],
        )
        self.assertIn(
            "authenticated-verifier-appliance-bridge",
            _PROFILE_CHECKS["mac-production-host"],
        )

    def test_darwin_x86_refuses_before_linux_sandbox_probes(self) -> None:
        with (
            patch.object(proofgraph_doctor.sys, "platform", "darwin"),
            patch.object(proofgraph_doctor.platform, "system", return_value="Darwin"),
            patch.object(proofgraph_doctor.platform, "machine", return_value="x86_64"),
            patch.object(
                proofgraph_doctor,
                "sandbox_capabilities",
                side_effect=AssertionError("sandbox probe must not run on Darwin"),
            ) as sandbox_probe,
            patch.object(
                proofgraph_doctor,
                "_bubblewrap_check",
                side_effect=AssertionError("Bubblewrap probe must not run on Darwin"),
            ) as bubblewrap_probe,
        ):
            checks = {item.name: item for item in _linux_checks()}
        self.assertFalse(checks["linux-x86-64"].available)
        self.assertFalse(checks["landlock"].available)
        self.assertFalse(checks["seccomp"].available)
        self.assertIn("not probed", checks["landlock"].detail)
        sandbox_probe.assert_not_called()
        bubblewrap_probe.assert_not_called()

    def test_mac_controller_accepts_native_arm_intel_and_rejects_rosetta(
        self,
    ) -> None:
        with (
            patch.object(proofgraph_doctor.sys, "platform", "darwin"),
            patch.object(proofgraph_doctor.platform, "system", return_value="Darwin"),
            patch.object(proofgraph_doctor.platform, "machine", return_value="arm64"),
            patch.object(
                proofgraph_doctor,
                "_darwin_sysctl_int",
                side_effect=AssertionError("native arm64 needs no translation probe"),
            ),
        ):
            arm = {item.name: item for item in _mac_checks()}
        self.assertTrue(arm["darwin-host"].available)
        self.assertTrue(arm["native-mac-process"].available)
        self.assertTrue(arm["native-verifier-disabled"].available)

        with (
            patch.object(proofgraph_doctor.sys, "platform", "darwin"),
            patch.object(proofgraph_doctor.platform, "system", return_value="Darwin"),
            patch.object(proofgraph_doctor.platform, "machine", return_value="x86_64"),
            patch.object(proofgraph_doctor, "_darwin_sysctl_int", return_value=0),
        ):
            intel = {item.name: item for item in _mac_checks()}
        self.assertTrue(intel["native-mac-process"].available)
        self.assertIn("Intel", intel["native-mac-process"].detail)

        def native_intel(name: str) -> int | None:
            return 0 if name == "hw.optional.arm64" else None

        with (
            patch.object(proofgraph_doctor.sys, "platform", "darwin"),
            patch.object(proofgraph_doctor.platform, "system", return_value="Darwin"),
            patch.object(proofgraph_doctor.platform, "machine", return_value="x86_64"),
            patch.object(
                proofgraph_doctor,
                "_darwin_sysctl_int",
                side_effect=native_intel,
            ),
        ):
            intel_without_translation_key = {
                item.name: item for item in _mac_checks()
            }
        self.assertTrue(
            intel_without_translation_key["native-mac-process"].available
        )

        def translated(name: str) -> int:
            return 1 if name in {"sysctl.proc_translated", "hw.optional.arm64"} else 0

        with (
            patch.object(proofgraph_doctor.sys, "platform", "darwin"),
            patch.object(proofgraph_doctor.platform, "system", return_value="Darwin"),
            patch.object(proofgraph_doctor.platform, "machine", return_value="x86_64"),
            patch.object(
                proofgraph_doctor,
                "_darwin_sysctl_int",
                side_effect=translated,
            ),
        ):
            rosetta = {item.name: item for item in _mac_checks()}
        self.assertFalse(rosetta["native-mac-process"].available)
        self.assertIn("Rosetta", rosetta["native-mac-process"].detail)

    def test_linux_execution_mode_rejects_qemu_user_masquerade(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-doctor-proc-") as raw:
            proc_root = Path(raw)
            (proc_root / "self").mkdir()
            (proc_root / "self" / "maps").write_text(
                "00400000-00401000 r-xp /usr/bin/qemu-x86_64-static\n",
                encoding="utf-8",
            )
            (proc_root / "cpuinfo").write_text(
                "vendor_id\t: GenuineIntel\nflags\t\t: sse2\n",
                encoding="utf-8",
            )
            with patch.object(
                proofgraph_doctor,
                "_linux_x86_64_platform",
                return_value=(True, "fixture Linux x86-64"),
            ):
                result = _linux_execution_mode_check(
                    proc_root=proc_root,
                    environment={},
                )
        self.assertFalse(result.available)
        self.assertIn("qemu-user", result.detail)
        with (
            patch.object(
                proofgraph_doctor,
                "_linux_x86_64_platform",
                return_value=(True, "fixture Linux x86-64"),
            ),
            patch.object(
                proofgraph_doctor,
                "_linux_execution_mode_check",
                return_value=result,
            ),
            patch.object(
                proofgraph_doctor,
                "sandbox_capabilities",
                side_effect=AssertionError(
                    "sandbox probe must not run under qemu-user"
                ),
            ) as sandbox_probe,
            patch.object(
                proofgraph_doctor,
                "_bubblewrap_check",
                side_effect=AssertionError(
                    "Bubblewrap probe must not run under qemu-user"
                ),
            ) as bubblewrap_probe,
        ):
            checks = {item.name: item for item in _linux_checks()}
        self.assertFalse(checks["landlock"].available)
        self.assertIn("execution mode", checks["landlock"].detail)
        sandbox_probe.assert_not_called()
        bubblewrap_probe.assert_not_called()

    def test_production_lean_layout_requires_exact_toolchain_and_elan_shims(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-doctor-lean-") as raw:
            root = Path(raw).resolve(strict=True)
            repository = root / "repository"
            repository.mkdir()
            identifier = "leanprover/lean4:v4.32.2"
            (repository / "lean-toolchain").write_text(
                identifier + "\n",
                encoding="ascii",
            )
            elan_root = root / "root-elan"
            command_root = root / "usr-local-bin"
            encoded = identifier.replace("/", "--").replace(":", "---")
            tool_bin = elan_root / "toolchains" / encoded / "bin"
            tool_bin.mkdir(parents=True)
            command_root.mkdir()
            elan = elan_root / "bin" / "elan"
            elan.parent.mkdir()
            for executable in (elan, tool_bin / "lean", tool_bin / "lake"):
                executable.write_bytes(b"#!/bin/sh\nexit 0\n")
                executable.chmod(0o700)
            (command_root / "lean").symlink_to(elan)
            (command_root / "lake").symlink_to(elan)
            with patch.object(
                proofgraph_doctor,
                "_linux_x86_64_platform",
                return_value=(True, "fixture Linux x86-64"),
            ):
                available = _production_lean_layout_check(
                    repository,
                    elan_root=elan_root,
                    command_root=command_root,
                )
                (command_root / "lake").unlink()
                rejected = _production_lean_layout_check(
                    repository,
                    elan_root=elan_root,
                    command_root=command_root,
                )
        self.assertTrue(available.available, available)
        self.assertFalse(rejected.available)

    def test_mac_production_host_has_no_unauthenticated_escape_hatch(self) -> None:
        bridge = _authenticated_verifier_appliance_bridge_check()
        self.assertFalse(bridge.available)
        self.assertIn("no authenticated", bridge.detail)
        self.assertFalse(build_report(("mac-production-host",))["ok"])

    def test_mac_controller_ci_covers_both_native_architectures_and_contracts(
        self,
    ) -> None:
        root = Path(__file__).resolve().parents[1]
        workflow = (
            root / ".github" / "workflows" / "framework-hardening.yml"
        ).read_text(encoding="utf-8")
        mac_job = workflow.split("  mac-controller:\n", maxsplit=1)[1].split(
            "  browser:\n",
            maxsplit=1,
        )[0]
        self.assertIn(
            "runner: macos-15\n            architecture: arm64",
            mac_job,
        )
        self.assertIn(
            "runner: macos-15-intel\n            architecture: x86_64",
            mac_job,
        )
        self.assertIn(
            'test "$(uname -m)" = "${{ matrix.architecture }}"',
            mac_job,
        )
        self.assertIn("make check-portable", mac_job)
        self.assertIn("make check-mac-controller", mac_job)

        makefile = (root / "Makefile").read_text(encoding="utf-8")
        portable = makefile.split("PORTABLE_TEST_MODULES :=", maxsplit=1)[1].split(
            "LINUX_TEST_MODULES :=",
            maxsplit=1,
        )[0]
        self.assertIn("tests.test_research_verifier_appliance", portable)
        self.assertIn("check-mac-controller:", makefile)
        self.assertIn("--require linux-verifier-appliance", makefile)
        self.assertIn("--require mac-production-host", makefile)
        self.assertIn('checks["linux-x86-64"]["available"]', makefile)
        self.assertIn('checks["linux-execution-mode"]["available"]', makefile)

        lean_linux = workflow.split("  lean-linux:\n", maxsplit=1)[1].split(
            "  cubic3dc-solver:\n",
            maxsplit=1,
        )[0]
        self.assertIn(
            "--require linux-verifier-appliance",
            lean_linux,
        )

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
