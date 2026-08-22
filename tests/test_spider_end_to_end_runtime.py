from __future__ import annotations

import sys
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph_spider_research.end_to_end_lean import resolved_lean_toolchain_digest
from proofgraph_spider_research.end_to_end_runtime import SpiderLeanRuntimeConfig
from proofgraph_spider_research.end_to_end_wire import lean_command_digest


class SpiderEndToEndRuntimeTests(unittest.TestCase):
    def test_runtime_round_trips_and_binds_command(self) -> None:
        command = (sys.executable, "-c", "print('ok')")
        runtime = SpiderLeanRuntimeConfig(
            base_project_payload_digest=sha256_digest(b"base"),
            command=command,
            command_digest=lean_command_digest(command),
            toolchain_digest=resolved_lean_toolchain_digest(command),
        )
        self.assertEqual(
            SpiderLeanRuntimeConfig.from_bytes(runtime.to_bytes()), runtime
        )
        self.assertEqual(runtime.payload_digest, sha256_digest(runtime.to_bytes()))


if __name__ == "__main__":
    unittest.main()
