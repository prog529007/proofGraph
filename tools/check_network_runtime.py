"""Mandatory real-PostgreSQL network tests; missing services are failures."""

from contextlib import ExitStack
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import unittest

from proofgraph_research.network_pki import private_file, write_private_new


def main():
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    if sys.version_info < (3, 14):
        raise SystemExit("network CI requires the declared Python 3.14+ runtime")
    for package in ("psycopg", "cryptography"):
        if importlib.util.find_spec(package) is None:
            raise SystemExit("install .[network-runtime] before running network CI")
    with ExitStack() as resources:
        configured = os.environ.get("PROOFGRAPH_NETWORK_TEST_DSN_FILE")
        if not configured:
            dsn = os.environ.get("PROOFGRAPH_NETWORK_TEST_DSN")
            if not dsn:
                raise SystemExit("a real PostgreSQL test DSN file is required; skipped integration tests do not pass CI")
            root = Path(resources.enter_context(tempfile.TemporaryDirectory(prefix="proofgraph-network-ci-")))
            configured = str(root / "dsn")
            write_private_new(Path(configured), dsn.encode())
            os.environ["PROOFGRAPH_NETWORK_TEST_DSN_FILE"] = configured
        private_file(configured)
        suite = unittest.defaultTestLoader.loadTestsFromNames([
            "tests.test_research_network_store", "tests.test_research_network_pki",
            "tests.test_research_network_runtime", "tests.test_research_network_http",
            "tests.test_research_network_process", "tests.test_research_network_routing",
            "tests.test_research_network_profiles",
            "tests.test_research_network_portability", "tests.test_research_network_placement",
            "tests.test_research_network_status",
            "tests.test_research_network_deadline",
            "tests.test_research_network_worker_loop",
        ])
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        if result.skipped:
            print("Network CI rejects skipped tests.", file=sys.stderr)
        return 0 if result.wasSuccessful() and not result.skipped else 1


if __name__ == "__main__":
    raise SystemExit(main())
