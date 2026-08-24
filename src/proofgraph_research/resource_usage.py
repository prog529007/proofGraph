"""Small, platform-aware resource measurements for research executors."""

from __future__ import annotations

import resource
import sys


def ru_maxrss_bytes(value: object, *, platform: str = sys.platform) -> int:
    """Convert ``getrusage().ru_maxrss`` to bytes without changing Linux.

    Python exposes the native platform unit: bytes on macOS and KiB on Linux.
    ProofGraph historically treated every host as Linux, inflating macOS
    measurements by 1024.  Unknown platforms retain the former KiB behavior
    instead of gaining an unverified conversion rule.
    """

    measured = max(0, int(value))
    return measured if platform == "darwin" else measured * 1024


def process_peak_memory_bytes() -> int:
    """Return the current process high-water mark in bytes."""

    usage = resource.getrusage(resource.RUSAGE_SELF)
    return ru_maxrss_bytes(usage.ru_maxrss)


__all__ = ["process_peak_memory_bytes", "ru_maxrss_bytes"]
