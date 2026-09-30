#!/bin/bash
# Provision a fresh Ubuntu 26.04 LTS host or guest as a ProofGraph Linux worker.
#
# Run as root on the machine that will run workers.  It installs the native
# tools the adaptive Linux preflight binds by hash and path (gcc-15 for the
# x86-64 Lean role runtime, Python 3.14, Lean 4.32.2 through Elan with its
# proxies on the frozen PATH, CaDiCaL, bubblewrap and socat), pins both model
# clients to their qualified versions, and applies the AppArmor bubblewrap
# steps that Claude Code's nested sandbox needs.  It installs no sign-in: log
# in to Codex and Claude Code as root afterwards.  Rerunning is harmless.
set -euo pipefail

CODEX_VERSION="${CODEX_VERSION:-0.153.4}"
CLAUDE_VERSION="${CLAUDE_VERSION:-2.1.280}"
LEAN_TOOLCHAIN="leanprover/lean4:v4.32.2"

test "$(id -u)" = 0 || { echo "run as root" >&2; exit 1; }
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y git curl ca-certificates build-essential gcc g++ bubblewrap socat \
  libseccomp2 cadical nodejs npm tmux ripgrep file apparmor-profiles \
  python3.14 python3.14-venv python3.14-dev libpython3.14

# The x86-64 Lean role runtime binds this exact compiler path.
if [ "$(uname -m)" = x86_64 ]; then test -x /usr/bin/x86_64-linux-gnu-gcc-15; fi

# Nested bubblewrap: the permissive profile the client documents, with the
# distribution's own bwrap-userns-restrict profile disabled, because that one
# loads after it at boot and re-confines bwrap.  See RUNNING_PROOFGRAPH.md.
mkdir -p /etc/apparmor.d/disable
ln -sf /etc/apparmor.d/bwrap-userns-restrict /etc/apparmor.d/disable/
apparmor_parser -R /etc/apparmor.d/bwrap-userns-restrict 2>/dev/null || true
cat > /etc/apparmor.d/bwrap <<'PROFILE'
abi <abi/4.0>,
include <tunables/global>
profile bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,
  include if exists <local/bwrap>
}
PROFILE
apparmor_parser -r /etc/apparmor.d/bwrap

python3.14 -I -c 'import bz2, ctypes, ensurepip, lzma, sqlite3, ssl, venv, zlib; import compression.zstd'

# Lean: Elan under /root, the pinned toolchain as default, and the elan
# proxies for lean and lake on the frozen PATH; /root/.elan must be readable
# by the sandboxed commands that run as root inside the outer namespace.
export ELAN_HOME=/root/.elan
if [ ! -x /root/.elan/bin/elan ]; then
  curl -fsSL https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh | sh -s -- -y --default-toolchain none
fi
/root/.elan/bin/elan toolchain install "$LEAN_TOOLCHAIN" 2>/dev/null || true
/root/.elan/bin/elan default "$LEAN_TOOLCHAIN"
ln -sfn /root/.elan/bin/elan /usr/local/bin/lean
ln -sfn /root/.elan/bin/elan /usr/local/bin/lake
chmod 0711 /root
chmod -R a+rX /root/.elan
/usr/local/bin/lean --version

npm install -g "@openai/codex@${CODEX_VERSION}" >/dev/null
codex --version
curl -fsSL https://claude.ai/install.sh | CLAUDE_INSTALL_ALLOW_SUDO=1 bash -s "$CLAUDE_VERSION" >/dev/null
mkdir -p /root/.claude
printf '{\n  "env": { "DISABLE_AUTOUPDATER": "1" }\n}\n' > /root/.claude/settings.json
grep -q '/root/.local/bin' /root/.profile 2>/dev/null \
  || echo 'export PATH=/root/.local/bin:/root/.elan/bin:/usr/local/bin:$PATH' >> /root/.profile
/root/.local/bin/claude --version

cadical --version
echo "provisioned; sign in with 'codex login' and 'claude' (/login) as root, then run the preflight"
