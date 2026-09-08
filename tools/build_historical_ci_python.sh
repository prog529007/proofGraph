#!/usr/bin/env bash
set -euo pipefail
umask 077

# Authority-inert V1 regression runtime, not a qualified V2 deployment. The
# preserved V1 executor expects Python's configured LIBDIR to include the
# system ELF loader and libseccomp. Stage a normal /usr-layout, non-shared
# CPython build with DESTDIR; never install into the host's /usr or spoof
# sysconfig. CPython discovers its relocated stdlib beside the staged binary.
if (( $# != 2 )) || [[ $(uname -s) != Linux ]]; then
    printf 'usage: %s Python-3.14.7.tar.xz private-build-parent\n' "$0" >&2
    exit 2
fi
archive="$(realpath "$1")"
build_parent="$(realpath "$2")"
test -f "$archive"
test -d "$build_parent"
test "$(stat -c %u "$build_parent")" = "$(id -u)"
test "$(stat -c %a "$build_parent")" = 700
printf '%s  %s\n' \
    3b48dac8fb59f62eaa67ac83c1eb12bda1b7a08406dd286e252c11a66be27f81 \
    "$archive" | sha256sum --check -
build_root="$(mktemp -d "$build_parent/historical-python.XXXXXX")"
printf 'Build and logs: %s\n' "$build_root"
tar -xJf "$archive" -C "$build_root"
cd "$build_root/Python-3.14.7"
./configure --prefix=/usr --disable-shared --with-ensurepip=no \
    > "$build_root/configure.log" 2>&1
make -j4 > "$build_root/build.log" 2>&1
make altinstall DESTDIR="$build_root/stage" COMPILEALL_OPTS='-j4' \
    > "$build_root/install.log" 2>&1
staged_python="$build_root/stage/usr/bin/python3.14"
ln -s python3.14 "$build_root/stage/usr/bin/python3"
"$staged_python" -I -c '
import ctypes, pathlib, sys, sysconfig
assert sys.version_info[:2] == (3, 14)
assert pathlib.Path(sys.base_prefix) == pathlib.Path(sys.argv[1])
assert pathlib.Path(sysconfig.get_path("stdlib")).is_relative_to(sys.base_prefix)
assert sysconfig.get_config_var("LIBDIR") == "/usr/lib"
ctypes.CDLL("libseccomp.so.2")
print(sys.version)
' "$build_root/stage/usr"
printf 'Regression Python: %s\n' "$staged_python"
if [[ -n ${GITHUB_PATH:-} ]]; then
    printf '%s\n' "$build_root/stage/usr/bin" >> "$GITHUB_PATH"
fi
