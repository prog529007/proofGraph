"""Read frozen test inputs from exact Git objects, never from current code.

This is test-only byte transport. It neither imports historical code nor
changes a package lock, approval, source file, or Git reference.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path, PurePosixPath
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[1]
SYNTHETIC_SOURCE_COMMIT = "ca187cc6f787f47c43f2a67074d7ae77beca377c"
V1_SOURCE_COMMIT = "30b2756fd96cc242463f7a5c717e312a9c987bcd"
V1_SOURCE_HASHES = {
    "src/proofgraph/bundle.py": "588517a9c0231f0958e706610382a23437bb451d9251e29fe235b3ca066ec879",
    "src/proofgraph/reproduction.py": "ac4cae0dcc4c92172183a6b4dff10164332221339c2346caf484032a58a27c31",
    "src/proofgraph/models.py": "7c901ee74c54e847c6952ae21f232518f302c56bcefcee0177682fe4823cc28f",
    "src/proofgraph/policy.py": "3b1cff8f83cf5f56cff3f38e181b81cc204b1841af77f05df2ed32e6f24ee692",
    "src/proofgraph/closure.py": "b5a4ef793ea6172b82ee44df94aabca74ed6507c8f3c724d3ba7e9d5638f8b94",
    "src/proofgraph/runtime.py": "48384885b71c0ea8ea117318924b05ac8d280f6bb0f4362791b34c7e1446f975",
}
V1_REPRODUCTION_ISSUER = (
    "sha256:0006b0ad659a32e5c306d40ff74ea63bcc543900a8f04bc664376444c67c9785"
)


def historical_source_bytes(commit: str, relative: str) -> bytes:
    if commit not in (SYNTHETIC_SOURCE_COMMIT, V1_SOURCE_COMMIT):
        raise ValueError("historical source must use a pinned full commit")
    path = PurePosixPath(relative)
    if (path.is_absolute() or path.as_posix() != relative
            or any(part in ("", ".", "..") for part in relative.split("/"))
            or "\x00" in relative or "\\" in relative):
        raise ValueError("historical source path must be canonical and relative")
    result = subprocess.run(
        ["git", "-C", str(ROOT), "ls-tree", "-z", commit, "--", relative],
        check=False, capture_output=True, timeout=10,
    )
    if result.returncode or not result.stdout:
        raise RuntimeError(
            "pinned historical source is unavailable; fetch the exact commits "
            "or use actions/checkout with fetch-depth: 0"
        )
    entries = result.stdout.rstrip(b"\x00").split(b"\x00")
    if len(entries) != 1:
        raise ValueError("historical source must name one regular blob")
    metadata, name = entries[0].split(b"\t", 1)
    mode, kind, object_id = metadata.decode("ascii").split()
    if mode not in ("100644", "100755") or kind != "blob" or name.decode() != relative:
        raise ValueError("historical source must name one regular blob")
    prefix = ["git", "-C", str(ROOT), "cat-file"]
    size = int(subprocess.run(
        [*prefix, "-s", object_id], check=True, capture_output=True, timeout=10,
    ).stdout)
    if not 0 <= size <= 8 * 1024 * 1024:
        raise ValueError("historical source exceeds the bounded fixture size")
    payload = subprocess.run(
        [*prefix, "blob", object_id], check=True, capture_output=True, timeout=10,
    ).stdout
    if len(payload) != size:
        raise ValueError("historical source size changed")
    return payload


def require_frozen_v1_receipt_runtime(test: unittest.TestCase) -> None:
    """Do not pretend a host-bound old receipt is a current-build fixture."""
    if os.environ.get("PROOFGRAPH_RUN_FROZEN_V1_RECEIPT") != "1":
        test.skipTest(
            "exact historical source and host runtime required; frozen bytes "
            "are checked by test_historical_source_boundary"
        )
    for relative, expected in V1_SOURCE_HASHES.items():
        test.assertEqual(
            hashlib.sha256((ROOT / relative).read_bytes()).hexdigest(), expected,
            "explicit historical receipt replay refuses successor source bytes",
        )
