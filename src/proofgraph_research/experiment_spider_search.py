"""Small deterministic producer for exercising the experiment protocol offline.

Not an agent baseline. Uses the existing bounded spider search implementation.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import time

from proofgraph_spiders.models import SixArmSpiderInstance
from proofgraph_spiders.search import search_graceful_spider

from .experiment_metrics import USAGE_FIELDS
from .experiment_spec import read_json, write_new


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node-limit", type=int, default=1000)
    parser.add_argument("request", type=Path)
    args = parser.parse_args()
    request = read_json(args.request)
    scopes = read_json(Path(request["inputs"]) / "spider-obligations.json")
    started = time.process_time_ns()
    for key, scope in scopes.items():
        result = search_graceful_spider(SixArmSpiderInstance.from_dict(scope), node_limit=args.node_limit)
        if result.certificate is not None:
            (Path(request["artifacts"]) / f"{key}.json").write_bytes(result.certificate.to_bytes())
    measured = {key: 0 for key in USAGE_FIELDS}
    measured["cpu_time_ms"] = (time.process_time_ns() - started) // 1_000_000
    measured["tool_calls"] = len(scopes)
    write_new(Path(request["usage"]), {"schema_version": 1, "measurements": measured})


if __name__ == "__main__":
    main()
