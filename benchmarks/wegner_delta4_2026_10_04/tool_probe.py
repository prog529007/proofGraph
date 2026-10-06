#!/usr/bin/env python3
"""Qualify mathematical tools through a model-free Codex command sandbox.

No authentication, model request, AWS operation, or research is performed.
The child uses the same minimal-read/proc-denied policy as native workers.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_research.codex_worker import codex_bubblewrap_filesystem_policy


PROBE = r'''
import importlib.metadata
import json
from pathlib import Path
import subprocess
import sys

import numpy as np
from scipy.optimize import linprog

r = linprog([1], bounds=[(2, None)], method="highs")
assert r.success and abs(r.fun - 2) < 1e-9
assert int(np.dot([1, 2], [3, 4])) == 11
def version(name, fallback):
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return fallback
versions = {"numpy": version("numpy", np.__version__)}
import scipy
versions["scipy"] = version("scipy", scipy.__version__)
if "--minimal" not in sys.argv:
    import cvxopt
    import igraph
    import networkx as nx
    import sympy
    import z3
    cvxopt.solvers.options["show_progress"] = False
    result = cvxopt.solvers.lp(cvxopt.matrix([1.0]), cvxopt.matrix([-1.0]),
                              cvxopt.matrix([-2.0]), solver="glpk")
    assert result["status"] == "optimal" and abs(result["x"][0] - 2) < 1e-9
    assert igraph.Graph.Ring(4).vcount() == 4
    assert nx.check_planarity(nx.cycle_graph(4))[0]
    assert sympy.Rational(1, 3) + sympy.Rational(2, 3) == 1
    solver = z3.Solver()
    n = z3.Int("n")
    solver.add(n > 1, n < 2)
    assert solver.check() == z3.unsat
    for name, fallback in (("cvxopt", cvxopt.__version__), ("igraph", igraph.__version__),
                           ("networkx", nx.__version__), ("sympy", sympy.__version__),
                           ("z3-solver", z3.get_full_version())):
        versions[name] = version(name, fallback)
# Exercise the exact utilities that panicked under Ubuntu's Rust selector.
assert subprocess.run(["/usr/bin/cat", "/workspace/math-probe.py"],
                      capture_output=True, check=True).stdout
assert subprocess.run(["/usr/bin/date", "-u", "+%s"],
                      capture_output=True, check=True).stdout.strip().isdigit()
try:
    with open("/proc/self/exe", "rb"):
        pass
except OSError:
    proc_denied = True
else:
    proc_denied = False
assert proc_denied
print(json.dumps({"status": "passed", "versions": versions,
                  "proc_denied": proc_denied, "model_calls": 0}, sort_keys=True))
'''


def probe(*, codex, python, bubblewrap, minimal=False, seconds=120):
    executable = Path(codex).resolve(strict=True)
    interpreter = Path(python).resolve(strict=True)
    bwrap = Path(bubblewrap).resolve(strict=True)
    if any(not path.is_file() for path in (executable, interpreter, bwrap)):
        raise ValueError("tools must resolve to regular executable files")
    # Debian BLAS/LAPACK SONAMEs resolve through public distro alternatives.
    # Native worker compiler roots expose these links; the standalone probe
    # must do so too, without mounting all of /etc or exposing client state.
    runtime_links = tuple(path for path in (Path('/etc/alternatives'),) if path.is_dir())
    roots = tuple(sorted({interpreter.parent, Path('/usr/bin'), *runtime_links}, key=str))
    permissions = codex_bubblewrap_filesystem_policy(roots)
    with tempfile.TemporaryDirectory(prefix="wegner-tool-probe-") as temporary:
        scratch = Path(temporary).resolve()
        (scratch / "home").mkdir()
        (scratch / "math-probe.py").write_text(PROBE, encoding="utf-8")
        argv = [str(bwrap), "--unshare-all", "--share-net", "--die-with-parent",
                "--new-session"]
        for root in ("/usr", "/bin", "/lib", "/lib64"):
            if Path(root).exists():
                argv += ["--ro-bind", root, root]
        for root in runtime_links:
            argv += ["--ro-bind", str(root), str(root)]
        argv += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
                 "--dir", "/proofgraph-state", "--tmpfs", "/proofgraph-state",
                 "--bind", str(scratch), "/workspace",
                 "--setenv", "HOME", "/workspace/home",
                 "--setenv", "CODEX_HOME", "/proofgraph-state",
                 "--setenv", "OPENBLAS_NUM_THREADS", "1",
                 "--setenv", "OMP_NUM_THREADS", "1",
                 "--chdir", "/workspace", "--", str(executable), "sandbox",
                 "--cd", "/workspace", "--permission-profile", "proofgraph_worker",
                 "--config", f"permissions.proofgraph_worker.filesystem={permissions}",
                 "--", str(interpreter), "-I", "-B", "/workspace/math-probe.py"]
        if minimal:
            argv.append("--minimal")
        completed = subprocess.run(argv, capture_output=True, timeout=seconds,
                                   env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
        lines = completed.stdout.splitlines()
        if completed.returncode or not lines:
            raise RuntimeError("mathematical command sandbox probe failed: "
                               + completed.stderr.decode(errors="replace")[-4096:])
        receipt = json.loads(lines[-1])
        if (receipt.get("status") != "passed" or receipt.get("model_calls") != 0
                or receipt.get("proc_denied") is not True):
            raise ValueError("unexpected tool probe receipt")
        return {**receipt, "profile": "proofgraph.wegner.math-tool-probe/1",
                "minimal": minimal, "probe_digest": sha256_digest(PROBE.encode()),
                "runtime_link_roots": [str(root) for root in runtime_links],
                "codex": str(executable), "python": str(interpreter),
                "authority_effect": "none"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--codex", type=Path, required=True)
    parser.add_argument("--python", type=Path, default=Path('/usr/bin/python3.14'))
    parser.add_argument("--bubblewrap", type=Path, default=Path('/usr/bin/bwrap'))
    parser.add_argument("--minimal", action="store_true", help="Only qualify NumPy/SciPy")
    args = parser.parse_args()
    result = probe(codex=args.codex, python=args.python, bubblewrap=args.bubblewrap,
                   minimal=args.minimal)
    print(canonical_json_bytes(result).decode())


if __name__ == "__main__":
    main()
