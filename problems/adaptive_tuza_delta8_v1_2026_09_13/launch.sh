#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "The adaptive Tuza run requires root for per-node systemd scopes." >&2
  exit 2
fi

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
repository_root="$(cd -- "${script_dir}/../.." && pwd -P)"
run_root="${1:-/root/proofgraph-runs/adaptive-tuza-delta8-v1-20260913}"
problem_path="${script_dir}/problem.txt"

if [[ "${run_root}" != /* ]]; then
  echo "The run root must be an absolute path." >&2
  exit 2
fi
if [[ ! -f "${problem_path}" ]]; then
  echo "The frozen Tuza problem brief is missing." >&2
  exit 2
fi

readonly -a update_units=(
  apt-daily.service
  apt-daily-upgrade.service
  apt-daily.timer
  apt-daily-upgrade.timer
)
updates_frozen=false

restore_updates() {
  if [[ "${updates_frozen}" == true ]]; then
    systemctl unmask --runtime "${update_units[@]}" >/dev/null 2>&1 || true
    systemctl start apt-daily.timer apt-daily-upgrade.timer >/dev/null 2>&1 || true
  fi
}

on_signal() {
  exit 143
}

trap restore_updates EXIT
trap on_signal HUP INT TERM

# The worker binds exact compiler/runtime bytes. Avoid package replacement
# between node checks, then restore the timers on every graceful exit.
systemctl mask --runtime --now "${update_units[@]}" >/dev/null
updates_frozen=true

cd -- "${repository_root}"
export PYTHONPATH="${repository_root}/src"
export PYTHONDONTWRITEBYTECODE=1
export PYTHONUNBUFFERED=1

set +e
/usr/bin/python3 -m proofgraph_research.adaptive_local \
  --run-root "${run_root}" \
  --problem "${problem_path}" \
  --workers 4 \
  --max-nodes unlimited \
  --max-depth unlimited \
  --max-children 8 \
  --max-concurrent 1 \
  --node-wall-time-ms 5400000 \
  --node-tool-calls 512 \
  --node-search-events 128 \
  --node-output-bytes 4194304 \
  --node-memory-high-bytes 17179869184 \
  --node-memory-bytes 21474836480 \
  --node-swap-bytes 8589934592 \
  --node-processes 512 \
  --host-memory-reserve-bytes 4294967296 \
  --run-wall-time-ms 86400000 \
  --ui-port 8785
campaign_status=$?
set -e

exit "${campaign_status}"
