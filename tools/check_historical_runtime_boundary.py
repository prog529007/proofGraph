"""Require actual Linux V1 regression execution, not a frozen-host receipt."""

from pathlib import Path
import sys
import unittest

from proofgraph.sandbox import sandbox_capabilities


def main() -> int:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    capabilities = sandbox_capabilities()
    if not capabilities.filesystem_isolation or not capabilities.network_isolation:
        raise SystemExit("historical runtime regression CI requires real Landlock/seccomp")
    from tests.test_reproduction_v2 import ReproductionV2Tests

    loader = unittest.TestLoader()
    names = [
        "tests.test_historical_source_boundary",
        "tests.test_campaign_runtime_support",
        "tests.test_campaign_observation",
        "tests.test_reproduction_execution",
    ]
    # This single preserved fixture binds the old source *and* old host's
    # executable bytes. Its source constants are checked independently above;
    # it cannot be reissued under a current-build approval. Every other V2
    # reproduction regression must actually execute in this lane.
    frozen = "test_v1_core_bytes_and_execution_fixture_are_unchanged"
    names.extend(
        "tests.test_reproduction_v2.ReproductionV2Tests." + name
        for name in loader.getTestCaseNames(ReproductionV2Tests) if name != frozen
    )
    result = unittest.TextTestRunner(verbosity=2).run(loader.loadTestsFromNames(names))
    if result.skipped:
        print("Historical runtime regression CI rejects skipped tests.", file=sys.stderr)
    return 0 if result.wasSuccessful() and not result.skipped else 1


if __name__ == "__main__":
    raise SystemExit(main())
