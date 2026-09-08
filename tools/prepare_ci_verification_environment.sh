#!/usr/bin/env bash
set -euo pipefail

# Prepare regression-test inputs only.  Nothing produced here is qualification
# evidence or an authority-bearing verifier runtime.
protect_python=false
if [[ ${1:-} == "--protect-python" ]]; then
    protect_python=true
    shift
fi
if (( $# != 0 )); then
    printf 'usage: %s [--protect-python]\n' "$0" >&2
    exit 2
fi

: "${RUNNER_TEMP:?RUNNER_TEMP must be set by the CI runner}"
: "${GITHUB_ENV:?GITHUB_ENV must be set by GitHub Actions}"
: "${GITHUB_PATH:?GITHUB_PATH must be set by GitHub Actions}"

umask 077
private_tmp="${RUNNER_TEMP}/proofgraph-private-test-tmp"
if [[ -e "$private_tmp" || -L "$private_tmp" ]]; then
    printf 'private CI temporary root already exists: %s\n' "$private_tmp" >&2
    exit 1
fi
mkdir -m 0700 "$private_tmp"
{
    printf 'TMPDIR=%s\n' "$private_tmp"
    printf 'PROOFGRAPH_CI_PRIVATE_TMPDIR=%s\n' "$private_tmp"
} >> "$GITHUB_ENV"

if [[ $protect_python != true ]]; then
    exit 0
fi
if [[ $(uname -s) != Linux ]]; then
    printf '%s\n' '--protect-python is supported only on Linux' >&2
    exit 1
fi

source_prefix="$(python3 -c 'from pathlib import Path; import sys; print(Path(sys.base_prefix).resolve(strict=True))')"
source_python="$(python3 -c 'from pathlib import Path; import sys; print(Path(sys.executable).resolve(strict=True))')"
relative_python="$(python3 -c 'from pathlib import Path; import sys; print(Path(sys.argv[2]).relative_to(Path(sys.argv[1])))' "$source_prefix" "$source_python")"
protected_parent=/usr/local/lib/proofgraph-ci-regression
protected_prefix="${protected_parent}/python"

# setup-python deliberately lives below a writable hosted-toolcache root.  A
# root-owned copy below /usr/local gives native regression tests a real
# non-substitutable runtime tree instead of teaching the verifier to trust the
# hosted cache.  The copy remains authority-inert and is discarded with the VM.
sudo test ! -e "$protected_parent"
sudo install -d -o root -g root -m 0755 "$protected_parent"
sudo cp -a "$source_prefix/." "$protected_prefix"
sudo chown -R root:root "$protected_parent"
sudo chmod -R go-w "$protected_parent"

# setup-python embeds an absolute toolcache RUNPATH. Rebase the copied ELF
# files before capturing any identities; LD_LIBRARY_PATH in the outer CI
# process is not inherited by the isolated launcher or target.
sudo /usr/bin/python3 tools/relocate_ci_python.py \
    "$source_prefix" "$protected_prefix" --patchelf "$(command -v patchelf)"

protected_python="${protected_prefix}/${relative_python}"
sudo test -f "$protected_python"
sudo test ! -L "$protected_python"
sudo test -x "$protected_python"
"$protected_python" -c \
    'from pathlib import Path; import sys; expected = Path(sys.argv[1]); raise SystemExit(0 if Path(sys.base_prefix).resolve(strict=True) == expected else "copied Python did not rebase into its protected runtime")' \
    "$protected_prefix"

env -i HOME=/nonexistent LANG=C.UTF-8 LC_ALL=C.UTF-8 PATH= \
    "$protected_python" -I -S -B -c '
from pathlib import Path
import ctypes, hashlib, json, resource, sys
root = Path(sys.argv[1])
assert Path(sys.base_prefix).resolve(strict=True) == root
libraries = []
for line in Path("/proc/self/maps").read_text().splitlines():
    fields = line.split(maxsplit=5)
    if len(fields) == 6 and fields[5].startswith("/"):
        path = Path(fields[5])
        if path.name.startswith("libpython") and ".so" in path.name:
            libraries.append(path.resolve(strict=True))
assert libraries and all(path.is_relative_to(root) for path in libraries), libraries
ctypes.CDLL("libseccomp.so.2")
' "$protected_prefix"

{
    printf 'PROOFGRAPH_CI_PROTECTED_PYTHON_ROOT=%s\n' "$protected_prefix"
    printf 'PROOFGRAPH_CI_PROTECTED_PYTHON=%s\n' "$protected_python"
    printf 'LD_LIBRARY_PATH=%s\n' "${protected_prefix}/lib"
    printf 'PYTHONDONTWRITEBYTECODE=1\n'
} >> "$GITHUB_ENV"
printf '%s\n' "${protected_prefix}/bin" >> "$GITHUB_PATH"
