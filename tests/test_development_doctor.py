from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch
import tempfile
import tomllib
import unittest

from tools import proofgraph_doctor
from tools.proofgraph_doctor import (
    DOCTOR_TYPE,
    LEAN_ROLE_RUNTIME_COMPILER_ENV,
    MINIMUM_PYTHON_VERSION,
    SUPPORTED_PROFILES,
    _PROFILE_CHECKS,
    _bubblewrap_check,
    _darwin_sysctl_int,
    _linux_checks,
    _linux_execution_mode_check,
    _darwin_checks,
    _lean_role_runtime_compiler_check,
    _production_lean_layout_check,
    build_report,
    collect_checks,
)


class DevelopmentDoctorTests(unittest.TestCase):
    def test_python_floor_matches_packaging_and_current_runtime_contract(self) -> None:
        root = Path(__file__).resolve().parents[1]
        metadata = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
        makefile = (root / "Makefile").read_text(encoding="utf-8")
        version_target = makefile.split("\ncheck-python-version:\n", maxsplit=1)[
            1
        ].split("\n\n", maxsplit=1)[0]
        self.assertEqual(MINIMUM_PYTHON_VERSION, (3, 14))
        self.assertEqual(metadata["project"]["requires-python"], ">=3.14")
        self.assertIn("required = (3, 14)", version_target)
        for target in ("test", "check", "check-portable", "check-distributed-poc"):
            with self.subTest(make_target=target):
                prerequisites = makefile.split(
                    f"\n{target}:", maxsplit=1
                )[1].split("\n", maxsplit=1)[0]
                self.assertIn("check-python-version", prerequisites)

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

    def test_platform_profiles_have_closed_explicit_requirements(self) -> None:
        self.assertIn("darwin-portable", SUPPORTED_PROFILES)
        self.assertIn("linux-x86-64-verifier-runtime", SUPPORTED_PROFILES)
        self.assertIn(
            "native-darwin-process",
            _PROFILE_CHECKS["darwin-portable"],
        )
        self.assertIn(
            "production-lean-layout",
            _PROFILE_CHECKS["linux-x86-64-verifier-runtime"],
        )
        self.assertIn(
            "linux-verifier-runtime-prerequisites",
            _PROFILE_CHECKS["linux-x86-64-verifier-runtime"],
        )
        self.assertNotIn("mac-controller", SUPPORTED_PROFILES)
        self.assertNotIn("mac-production-host", SUPPORTED_PROFILES)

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

    def test_darwin_portable_accepts_native_arm_intel_and_rejects_rosetta(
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
            arm = {item.name: item for item in _darwin_checks()}
        self.assertTrue(arm["darwin-host"].available)
        self.assertTrue(arm["native-darwin-process"].available)
        self.assertNotIn("native-verifier-disabled", arm)

        with (
            patch.object(proofgraph_doctor.sys, "platform", "darwin"),
            patch.object(proofgraph_doctor.platform, "system", return_value="Darwin"),
            patch.object(proofgraph_doctor.platform, "machine", return_value="x86_64"),
            patch.object(proofgraph_doctor, "_darwin_sysctl_int", return_value=0),
        ):
            intel = {item.name: item for item in _darwin_checks()}
        self.assertTrue(intel["native-darwin-process"].available)
        self.assertIn("Intel", intel["native-darwin-process"].detail)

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
                item.name: item for item in _darwin_checks()
            }
        self.assertTrue(
            intel_without_translation_key["native-darwin-process"].available
        )

        with (
            patch.object(proofgraph_doctor.sys, "platform", "darwin"),
            patch.object(proofgraph_doctor.platform, "system", return_value="Darwin"),
            patch.object(proofgraph_doctor.platform, "machine", return_value="x86_64"),
            patch.object(proofgraph_doctor, "_darwin_sysctl_int", return_value=None),
        ):
            intel_without_either_optional_key = {
                item.name: item for item in _darwin_checks()
            }
        self.assertTrue(
            intel_without_either_optional_key["native-darwin-process"].available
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
            rosetta = {item.name: item for item in _darwin_checks()}
        self.assertFalse(rosetta["native-darwin-process"].available)
        self.assertIn("Rosetta", rosetta["native-darwin-process"].detail)

        def contradictory_intel(name: str) -> int | None:
            return 1 if name == "hw.optional.arm64" else None

        with (
            patch.object(proofgraph_doctor.sys, "platform", "darwin"),
            patch.object(proofgraph_doctor.platform, "system", return_value="Darwin"),
            patch.object(proofgraph_doctor.platform, "machine", return_value="x86_64"),
            patch.object(
                proofgraph_doctor,
                "_darwin_sysctl_int",
                side_effect=contradictory_intel,
            ),
        ):
            arm_capable = {item.name: item for item in _darwin_checks()}
        self.assertFalse(arm_capable["native-darwin-process"].available)
        self.assertIn("ARM64-capable", arm_capable["native-darwin-process"].detail)

        with (
            patch.object(proofgraph_doctor.sys, "platform", "darwin"),
            patch.object(proofgraph_doctor.platform, "system", return_value="Darwin"),
            patch.object(proofgraph_doctor.platform, "machine", return_value="x86_64"),
            patch.object(
                proofgraph_doctor,
                "_darwin_sysctl_int",
                side_effect=RuntimeError("unavailable"),
            ),
        ):
            unavailable = {item.name: item for item in _darwin_checks()}
        self.assertFalse(unavailable["native-darwin-process"].available)
        self.assertIn("cannot prove", unavailable["native-darwin-process"].detail)

    def test_darwin_sysctl_distinguishes_absence_from_probe_failure(self) -> None:
        missing = subprocess.CompletedProcess(
            args=("/usr/sbin/sysctl",),
            returncode=1,
            stdout="",
            stderr="sysctl: unknown oid 'sysctl.proc_translated'\n",
        )
        with patch.object(
            proofgraph_doctor.subprocess,
            "run",
            return_value=missing,
        ) as run:
            self.assertIsNone(_darwin_sysctl_int("sysctl.proc_translated"))
        self.assertEqual(
            run.call_args.args[0],
            ("/usr/sbin/sysctl", "-n", "sysctl.proc_translated"),
        )

        failed = subprocess.CompletedProcess(
            args=("/usr/sbin/sysctl",),
            returncode=1,
            stdout="",
            stderr="sysctl: permission denied\n",
        )
        invalid = subprocess.CompletedProcess(
            args=("/usr/sbin/sysctl",),
            returncode=0,
            stdout="\n",
            stderr="",
        )
        for result in (failed, invalid):
            with (
                self.subTest(result=result),
                patch.object(
                    proofgraph_doctor.subprocess,
                    "run",
                    return_value=result,
                ),
                self.assertRaises(RuntimeError),
            ):
                _darwin_sysctl_int("sysctl.proc_translated")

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

    def test_darwin_ci_covers_both_native_architectures_and_contracts(
        self,
    ) -> None:
        root = Path(__file__).resolve().parents[1]
        workflow = (
            root / ".github" / "workflows" / "framework-hardening.yml"
        ).read_text(encoding="utf-8")
        mac_job = workflow.split("  darwin:\n", maxsplit=1)[1].split(
            "  browser:\n",
            maxsplit=1,
        )[0]
        self.assertIn("Darwin regression (no live VM)", mac_job)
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
        self.assertIn("make check-darwin-portable", mac_job)
        self.assertIn("make check-darwin-seatbelt-experimental", mac_job)
        self.assertIn("make check-macos-verifier-vm-runner", mac_job)

        makefile = (root / "Makefile").read_text(encoding="utf-8")
        portable = makefile.split("PORTABLE_TEST_MODULES :=", maxsplit=1)[1].split(
            "LINUX_TEST_MODULES :=",
            maxsplit=1,
        )[0]
        self.assertIn("tests.test_research_experimental_darwin_verifier", portable)
        self.assertIn("check-darwin-portable:", makefile)
        self.assertIn("check-darwin-seatbelt-experimental:", makefile)
        self.assertIn("check-macos-verifier-vm-runner:", makefile)
        self.assertIn(
            "PROOFGRAPH_RUN_DARWIN_SEATBELT_INTEGRATION=1",
            makefile,
        )
        darwin_v2_make = makefile.split(
            "check-darwin-v2-experimental:", maxsplit=1
        )[1].split("\ncheck-macos-verifier-vm-runner:", maxsplit=1)[0]
        self.assertGreaterEqual(darwin_v2_make.count(".resolve(strict=True)"), 2)
        self.assertIn('test ! -L "$$launcher"', darwin_v2_make)
        self.assertIn(
            'case "$$launcher" in "$$runtime"/*)',
            darwin_v2_make,
        )
        self.assertIn("PROOFGRAPH_RUN_DARWIN_V2_INTEGRATION=1", darwin_v2_make)
        self.assertIn(
            'PROOFGRAPH_DARWIN_V2_TEST_PYTHON="$$launcher"',
            darwin_v2_make,
        )
        self.assertIn(
            "PROOFGRAPH_REQUIRE_GENERATED_GF2_DARWIN_ARM64_PUBLISHER=1",
            darwin_v2_make,
        )
        self.assertIn("$(DARWIN_V2_ARM64_INTEGRATION_TESTS)", darwin_v2_make)
        self.assertIn("-Xswiftc -strict-concurrency=complete", makefile)
        self.assertIn("tests.test_executor_v2", portable)
        self.assertIn(
            "tests.test_verification_live_linux_qualification_v2", portable
        )
        self.assertIn("check-linux-v2-experimental:", makefile)
        linux_v2_make = makefile.split(
            "check-linux-v2-experimental:", maxsplit=1
        )[1].split("\ncheck-linux-v2-arm64-experimental:", maxsplit=1)[0]
        self.assertIn("sys.exit(not report.enforceable)", linux_v2_make)
        self.assertNotIn("assert report.enforceable", linux_v2_make)
        self.assertIn(
            "$(LINUX_V2_NATIVE_REGRESSION_TEST_MODULES)",
            linux_v2_make,
        )
        linux_v2_arm64_make = makefile.split(
            "check-linux-v2-arm64-experimental:", maxsplit=1
        )[1].split("\ncheck-lean:", maxsplit=1)[0]
        self.assertIn("LocalExecutorV2Arm64", linux_v2_arm64_make)
        self.assertIn("sys.exit(not report.enforceable)", linux_v2_arm64_make)
        self.assertIn(
            "$(LINUX_V2_NATIVE_REGRESSION_TEST_MODULES)",
            linux_v2_arm64_make,
        )
        live_make = makefile.split(
            "check-linux-v2-live-qualification:", maxsplit=1
        )[1].split("\ncheck-lean:", maxsplit=1)[0]
        strace_make = makefile.split(
            "check-strace-runtime-trace:", maxsplit=1
        )[1].split("\ncheck-linux:", maxsplit=1)[0]
        self.assertIn("_parse_strace_version_output", strace_make)
        self.assertNotIn("re.search", strace_make)
        self.assertIn(
            "PROOFGRAPH_REQUIRE_LINUX_V2_LIVE_QUALIFICATION=1", live_make
        )
        self.assertIn(
            "tests.test_verification_live_linux_qualification_v2", live_make
        )
        self.assertIn("--require linux-x86-64-verifier-runtime", makefile)
        self.assertNotIn("--require mac-production-host", makefile)
        self.assertIn('checks["linux-x86-64"]["available"]', makefile)
        self.assertIn('checks["linux-execution-mode"]["available"]', makefile)

        lean_linux = workflow.split("  lean-linux:\n", maxsplit=1)[1].split(
            "  cubic3dc-solver:\n",
            maxsplit=1,
        )[0]
        self.assertIn(
            "--require linux-x86-64-verifier-runtime",
            lean_linux,
        )

        linux_v2_x86_64 = workflow.split(
            "  linux-v2-experimental:\n", maxsplit=1
        )[1].split("  linux-v2-arm64-experimental:\n", maxsplit=1)[0]
        linux_v2_arm64 = workflow.split(
            "  linux-v2-arm64-experimental:\n", maxsplit=1
        )[1].split("  lean:\n", maxsplit=1)[0]
        self.assertIn('test "$(uname -m)" = x86_64', linux_v2_x86_64)
        self.assertIn("runs-on: ubuntu-24.04", linux_v2_x86_64)
        self.assertIn("libseccomp2", linux_v2_x86_64)
        self.assertIn("strace", linux_v2_x86_64)
        self.assertIn(
            "make check-linux-v2-experimental", linux_v2_x86_64
        )
        self.assertIn(
            "make check-linux-v2-live-qualification", linux_v2_x86_64
        )
        self.assertIn(
            "linux-v2-x86-64-live-qualification-input", linux_v2_x86_64
        )
        self.assertIn("runs-on: ubuntu-24.04-arm", linux_v2_arm64)
        self.assertIn('test "$(uname -m)" = aarch64', linux_v2_arm64)
        self.assertIn(
            "make check-linux-v2-arm64-experimental", linux_v2_arm64
        )
        self.assertIn(
            "make check-linux-v2-live-qualification", linux_v2_arm64
        )
        self.assertIn(
            "linux-v2-arm64-live-qualification-input", linux_v2_arm64
        )

    def test_linux_v2_strict_gate_survives_python_optimization(self) -> None:
        root = Path(__file__).resolve().parents[1]
        environment = dict(os.environ)
        environment.update(
            {
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONOPTIMIZE": "1",
                "QEMU_CPU": "proofgraph-test-marker",
            }
        )
        environment["PYTHONPATH"] = (root / "src").as_posix()
        result = subprocess.run(
            (
                sys.executable,
                "-c",
                "from dataclasses import asdict; import json, sys; "
                "from proofgraph.executor_v2 import LocalExecutorV2; "
                "report = LocalExecutorV2.capability_report(); "
                "print(json.dumps(asdict(report), sort_keys=True)); "
                "sys.exit(not report.enforceable)",
            ),
            cwd=root,
            env=environment,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=15,
        )
        diagnostic = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0, diagnostic)
        self.assertIn('"known_qemu_user_indicators_absent": false', diagnostic)
        self.assertNotIn("Ran ", diagnostic)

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
