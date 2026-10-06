"""Portable defaults for local mathematical tools, not model/tool restrictions."""

from __future__ import annotations

import os


DEFAULT_NODE_TASKS = 2048


def tool_thread_budget(parallel_nodes: int = 1) -> int:
    if type(parallel_nodes) is not int or parallel_nodes < 1:
        raise ValueError("parallel nodes must be positive")
    cpus = len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else (os.cpu_count() or 1)
    return max(1, min(256, cpus // parallel_nodes))


def tool_environment(threads: int) -> dict[str, str]:
    if type(threads) is not int or not 1 <= threads <= 256:
        raise ValueError("native tool threads must be in 1..256")
    # These reach model-launched commands even when Codex inherits no ambient
    # environment. Defaults can be overridden by an individual tool invocation;
    # CPU affinity, memory and TasksMax remain the actual OS resource boundary.
    return {name: str(threads) for name in (
        "OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS",
        "NUMEXPR_NUM_THREADS", "VECLIB_MAXIMUM_THREADS", "RAYON_NUM_THREADS",
        "PROOFGRAPH_TOOL_THREADS",
    )}
