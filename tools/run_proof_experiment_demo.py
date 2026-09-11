#!/usr/bin/env python3
"""Create and run an offline finite-certificate calibration, without model calls."""

from pathlib import Path
import sys

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_spiders.models import SixArmSpiderInstance
from proofgraph_research.experiment_runner import run
from proofgraph_research.experiment_spec import freeze, write_new


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: run_proof_experiment_demo.py NEW_WORKSPACE")
    workspace = Path(sys.argv[1]).absolute()
    workspace.mkdir(mode=0o700)
    inputs = workspace / "inputs"
    inputs.mkdir()
    (inputs / "problem.txt").write_text(
        "Find positive graceful-labeling certificates for exactly the finite instances in "
        "spider-obligations.json. This is a calibration, not a universal theorem.\n")
    write_new(inputs / "spider-obligations.json", {"root": SixArmSpiderInstance((2,) * 6).to_dict()})
    source = Path(__file__).resolve().parents[1] / "src"
    bindings = [str(source / name) for name in ("proofgraph_spiders", "proofgraph_graphs")]
    bindings += [str(source / "proofgraph" / "canonical.py")]

    def command(module):
        return {"argv": [str(Path(sys.executable).resolve()), "-B", "-m", module, "{request}"],
                "bindings": bindings + [str(source / (module.replace(".", "/") + ".py"))],
                "env": {"PYTHONPATH": str(source)}, "inherit_env": []}

    spec = {
        "schema_version": 1, "name": "finite-spider-calibration", "comparison": "controlled",
        "repetitions": 2, "order_seed": 17,
        "budget": {"wall_time_ms": 5000, "worker_time_ms": 5000,
                   "checker_time_ms": 5000, "output_bytes": 1_048_576},
        "knowledge": {"network": "disabled", "runtime_fingerprint": sha256_digest(sys.version.encode()),
                      "description": "Deterministic stdlib-only local calibration; no model or network use."},
        "tasks": [{"id": "spider", "inputs": str(inputs), "problem": "problem.txt",
                   "obligations": ["root"], "checker": command("proofgraph_research.experiment_spider_checker"),
                   "lean_project": None, "lean_statement": None}],
        "arms": [{"id": "finite-dfs", "adapter": "command",
                  "command": command("proofgraph_research.experiment_spider_search"),
                  "model": "deterministic-dfs", "workers": 1, "node_limit": 1, "options": []}],
    }
    write_new(workspace / "spec.json", spec)
    freeze(spec, workspace / "experiment")
    print(canonical_json_bytes(run(workspace / "experiment")).decode())


if __name__ == "__main__":
    main()
