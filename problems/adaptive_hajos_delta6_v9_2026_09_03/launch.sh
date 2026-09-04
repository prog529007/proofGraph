#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "V9 requires root so each Codex node can run in its own systemd scope." >&2
  exit 2
fi

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
repository_root="$(cd -- "${script_dir}/../.." && pwd -P)"
run_root="${1:-/root/proofgraph-runs/adaptive-hajos-delta6-v9-20260903}"
problem_path="${script_dir}/problem.txt"

if [[ "${run_root}" != /* ]]; then
  echo "V9 run root must be an absolute path." >&2
  exit 2
fi
if [[ ! -f "${problem_path}" ]]; then
  echo "V9 problem.txt is missing; run build.py before launching." >&2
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

# Keep the compiler/runtime bytes stable across every node check. Runtime masks
# disappear on reboot and are removed on normal or signalled launcher exit.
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
  --workers 1 \
  --max-nodes unlimited \
  --max-depth unlimited \
  --max-children 8 \
  --max-concurrent 1 \
  --node-wall-time-ms 5400000 \
  --node-tool-calls 512 \
  --node-search-events 128 \
  --node-output-bytes 4194304 \
  --node-memory-high-bytes 21474836480 \
  --node-memory-bytes 25769803776 \
  --node-swap-bytes 8589934592 \
  --node-processes 512 \
  --host-memory-reserve-bytes 3221225472 \
  --run-wall-time-ms 86400000 \
  --ui-port 8785
campaign_status=$?
set -e

exit "${campaign_status}"
