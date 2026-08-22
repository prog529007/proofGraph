from __future__ import annotations

import unittest

from proofgraph_research.resource_usage import ru_maxrss_bytes


class ResearchResourceUsageTests(unittest.TestCase):
    def test_linux_kib_measurement_is_converted_to_bytes(self) -> None:
        self.assertEqual(
            ru_maxrss_bytes(12_345, platform="linux"),
            12_345 * 1024,
        )

    def test_macos_byte_measurement_is_not_scaled_again(self) -> None:
        self.assertEqual(
            ru_maxrss_bytes(12_345, platform="darwin"),
            12_345,
        )

    def test_negative_native_measurement_is_clamped_before_conversion(self) -> None:
        self.assertEqual(ru_maxrss_bytes(-1, platform="linux"), 0)
        self.assertEqual(ru_maxrss_bytes(-1, platform="darwin"), 0)


if __name__ == "__main__":
    unittest.main()
