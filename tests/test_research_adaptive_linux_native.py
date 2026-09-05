"""Real Linux checks; explicit CI enrollment turns missing capabilities fatal."""

from __future__ import annotations

import os
import sys
import unittest

from tools.check_adaptive_linux_runtime import run_probe


class AdaptiveLinuxNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        required = os.environ.get("PROOFGRAPH_REQUIRE_ADAPTIVE_LINUX")
        if required is not None and required not in {"linux-arm64", "linux-x86_64"}:
            raise RuntimeError("PROOFGRAPH_REQUIRE_ADAPTIVE_LINUX must name an exact profile")
        if required is None:
            if sys.platform != "linux":
                raise unittest.SkipTest("native Linux kernel is unavailable")
            profile = {"aarch64": "linux-arm64", "x86_64": "linux-x86_64"}.get(os.uname().machine)
            if profile is None:
                raise unittest.SkipTest("native adaptive Linux architecture is unavailable")
        else:
            profile = required
        try:
            cls.report = run_probe(
                profile,
                require_systemd=os.environ.get("PROOFGRAPH_REQUIRE_ADAPTIVE_SYSTEMD") == "1",
            )
        except Exception as exc:
            if required is not None:
                raise
            raise unittest.SkipTest(
                "native prerequisite unavailable; set PROOFGRAPH_REQUIRE_ADAPTIVE_LINUX "
                f"to make this fatal: {exc}"
            ) from exc

    def test_c_and_cxx_execute_with_the_declared_native_architecture(self) -> None:
        self.assertTrue(self.report["ok"])
        for name in ("c_compile_execute", "cxx_compile_execute", "compiled_outputs_native"):
            self.assertIs(self.report["namespace"][name], True)

    def test_kernel_denies_undeclared_reads_writes_and_symlink_escape(self) -> None:
        for name in ("declared_read", "read_only_write_denied", "outside_read_denied",
                     "symlink_escape_denied", "outside_write_denied", "workspace_write",
                     "host_inputs_unchanged"):
            self.assertIs(self.report["namespace"][name], True)

    def test_network_namespace_cannot_reach_a_confirmed_host_listener(self) -> None:
        self.assertIs(self.report["namespace"]["network_namespace_distinct"], True)
        self.assertIs(self.report["namespace"]["host_listener_denied"], True)

    def test_requested_systemd_scope_includes_limits_and_descendants(self) -> None:
        if os.environ.get("PROOFGRAPH_REQUIRE_ADAPTIVE_SYSTEMD") == "1":
            for name in ("memory_limits", "pids_limit", "memory_accounting",
                         "pids_accounting", "descendant_membership"):
                self.assertIs(self.report["systemd"][name], True)
        else:
            self.assertIsNone(self.report["systemd"])


if __name__ == "__main__":
    unittest.main()
