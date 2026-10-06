#!/usr/bin/env bash
# Fresh Ubuntu 26.04 amd64/root setup, before authentication or timed research.
# This wrapper does not start a campaign, sign in, clone author code or call a
# model. The common provisioner installs the already-qualified native clients.
# GNU utilities preserve the existing proc-denied command policy on Ubuntu 26.
set -euo pipefail

wegner_validate_removal_plan() {
  local pg_action pg_package pg_remainder
  while read -r pg_action pg_package pg_remainder; do
    if [[ "$pg_action" == "Remv" ]]; then
      case "$pg_package" in
        build-essential|build-essential:amd64|coreutils-from-uutils|coreutils-from-uutils:amd64)
          ;;
        *)
          printf 'Refusing unexpected package removal: %s\n' "$pg_package" >&2
          return 1
          ;;
      esac
    fi
  done
}

wegner_select_gnu_coreutils() {
  local pg_removal_plan
  # Keep the actual toolchain installed even if its metapackage must be removed.
  # Never autoremove compiler or library dependencies during this selector swap.
  apt-mark manual gcc g++ make libc6-dev gnu-coreutils
  pg_removal_plan="$(LC_ALL=C apt-get -s -o DPkg::Lock::Timeout=300 install -y \
    coreutils-from-gnu coreutils-from-uutils- --allow-remove-essential)"
  printf '%s\n' "$pg_removal_plan"
  wegner_validate_removal_plan <<< "$pg_removal_plan"
  LC_ALL=C apt-get -o DPkg::Lock::Timeout=300 install -y \
    coreutils-from-gnu coreutils-from-uutils- --allow-remove-essential
  apt-mark manual gcc g++ make libc6-dev gnu-coreutils
}

wegner_check_native_utilities() {
  local pg_utility pg_version
  for pg_utility in cat date ls mkdir sha256sum; do
    pg_version="$("/usr/bin/$pg_utility" --version)"
    if [[ "$pg_version" != *"GNU coreutils"* ]]; then
      printf 'Expected GNU coreutils implementation of %s\n' "$pg_utility" >&2
      return 1
    fi
    printf '%s\n' "$pg_version" | sed -n '1p'
  done
  /usr/bin/gcc --version | sed -n '1p'
  /usr/bin/g++ --version | sed -n '1p'
  /usr/bin/make --version | sed -n '1p'
  dpkg-query -W -f='${binary:Package}\t${Version}\t${Status}\n' \
    gcc g++ make libc6-dev gnu-coreutils coreutils-from-gnu
}

wegner_math_receipt() {
  # Distro packages live under /usr and work with the frozen system interpreter.
  # CVXPY is not an Ubuntu resolute package and is not used by the historical
  # LP call. It remains an optional researcher-installed workspace dependency.
  OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 /usr/bin/python3.14 -I -B - <<'PYTHON'
import importlib.metadata
import importlib.util
import json
import subprocess
import sys

import cvxopt
import igraph
import networkx
import numpy
import scipy
import sympy
import z3
from scipy.optimize import linprog

assert int(numpy.dot([1, 2], [3, 4])) == 11
lp = linprog([1], bounds=[(2, None)], method="highs")
assert lp.success and abs(lp.fun - 2) < 1e-9
cvxopt.solvers.options["show_progress"] = False
cvxopt.solvers.options["glpk"] = {"msg_lev": "GLP_MSG_OFF"}
glpk = cvxopt.solvers.lp(cvxopt.matrix([1.0]), cvxopt.matrix([-1.0]),
                         cvxopt.matrix([-2.0]), solver="glpk")
assert glpk["status"] == "optimal" and abs(glpk["x"][0] - 2) < 1e-9
assert igraph.Graph.Ring(4).vcount() == 4
assert networkx.check_planarity(networkx.cycle_graph(4))[0]
assert sympy.Rational(1, 3) + sympy.Rational(2, 3) == 1
solver = z3.Solver()
integer = z3.Int("qualification_integer")
solver.add(integer > 1, integer < 2)
assert solver.check() == z3.unsat

versions = {name: importlib.metadata.version(name)
            for name in ("numpy", "scipy", "cvxopt", "igraph", "networkx", "sympy")}
versions["z3"] = z3.get_version_string()
packages = ("python3-numpy", "python3-scipy", "python3-cvxopt", "python3-igraph",
            "python3-networkx", "python3-sympy", "python3-z3", "gnu-coreutils",
            "coreutils-from-gnu", "gcc", "g++", "make", "libc6-dev", "git")
apt_receipt = subprocess.check_output(
    ["/usr/bin/dpkg-query", "-W", "-f=${binary:Package}\t${Version}\t${Status}\n",
     *packages], text=True)
rows = []
for line in apt_receipt.splitlines():
    package, version, status = line.split("\t", 2)
    assert status == "install ok installed", (package, status)
    rows.append({"package": package, "version": version, "status": status})
print(json.dumps({"profile": "proofgraph.wegner.provision-math-tools/1",
                  "status": "passed", "python": sys.version,
                  "package_versions": versions, "apt_packages": rows,
                  "glpk_backend_tested": True, "highs_backend_tested": True,
                  "cvxpy_optional": True,
                  "cvxpy_available": importlib.util.find_spec("cvxpy") is not None,
                  "model_calls": 0, "sandbox_qualified": False,
                  "upstream_author_program_reproduced": False}, sort_keys=True))
PYTHON
}

wegner_provision_main() {
  local pg_script_directory pg_repository
  if [[ "$EUID" != 0 ]]; then
    printf 'Run as root on the fresh launch host.\n' >&2
    return 1
  fi
  # Only this known distro/architecture has been selected for this launch path.
  . /etc/os-release
  if [[ "${ID:-}" != "ubuntu" || "${VERSION_ID:-}" != "26.04" || \
        "$(dpkg --print-architecture)" != "amd64" ]]; then
    printf 'This bootstrap requires Ubuntu 26.04 amd64.\n' >&2
    return 1
  fi
  pg_script_directory="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
  pg_repository="$(cd -- "$pg_script_directory/../.." && pwd -P)"
  export DEBIAN_FRONTEND=noninteractive
  bash "$pg_repository/tools/provision_linux_worker.sh"
  wegner_select_gnu_coreutils
  wegner_check_native_utilities
  apt-get -o DPkg::Lock::Timeout=300 install -y --no-remove --no-install-recommends \
    python3-numpy python3-scipy python3-cvxopt python3-igraph python3-networkx \
    python3-sympy python3-z3 git
  wegner_math_receipt
  printf 'Host tools installed; native command sandbox and worker preflights still required.\n'
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  if [[ "${1:-}" == "--check-removal-plan" && "$#" == 2 ]]; then
    # Safe offline check, useful for reviewing the exact apt simulation receipt.
    wegner_validate_removal_plan < "$2"
  elif [[ "$#" == 0 ]]; then
    wegner_provision_main
  else
    printf 'Usage: bash provision_host.sh [--check-removal-plan FILE]\n' >&2
    exit 2
  fi
fi
