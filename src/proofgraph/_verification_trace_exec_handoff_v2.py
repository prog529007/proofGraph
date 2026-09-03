"""Private Linux trace handoff that removes operator capabilities before exec.

This stdlib-only file is executed by descriptor path under the candidate's
exact launcher Python.  The parent deliberately gives it several publication
and executable capabilities so ``strace`` can start safely.  Only the pinned
target executable survives ``close_range``; its close-on-exec flag removes the
last nonstandard descriptor at the successful descriptor-bound exec.
"""

from __future__ import annotations

import ctypes
import errno
import os
import stat
import sys
from typing import NoReturn


_CLOSE_RANGE = 436
_CLOSE_RANGE_MAX_FD = (1 << 32) - 1
_MAX_TARGET_ENVIRONMENT_ENTRIES = 128
_MAX_TARGET_ENVIRONMENT_KEY_BYTES = 64
_MAX_TARGET_ENVIRONMENT_VALUE_BYTES = 4096


def _fail() -> NoReturn:
    os._exit(125)


def _syscall(number: int, *arguments: object) -> int:
    libc = ctypes.CDLL(None, use_errno=True)
    result = int(libc.syscall(number, *arguments))
    if result < 0:
        error_number = ctypes.get_errno()
        raise OSError(error_number, os.strerror(error_number))
    return result


def _canonical_descriptor(value: str) -> int:
    if (
        not value.isascii()
        or not value.isdigit()
        or (len(value) > 1 and value.startswith("0"))
    ):
        _fail()
    descriptor = int(value)
    if not 3 <= descriptor <= _CLOSE_RANGE_MAX_FD:
        _fail()
    return descriptor


def _canonical_count(value: str) -> int:
    if (
        not value.isascii()
        or not value.isdigit()
        or (len(value) > 1 and value.startswith("0"))
    ):
        _fail()
    count = int(value)
    if not 0 <= count <= _MAX_TARGET_ENVIRONMENT_ENTRIES:
        _fail()
    return count


def _target_environment_entry(key: str, value: str) -> tuple[str, str]:
    if (
        not key.isascii()
        or not key
        or len(key) > _MAX_TARGET_ENVIRONMENT_KEY_BYTES
        or key[0] not in "ABCDEFGHIJKLMNOPQRSTUVWXYZ_"
        or any(
            character not in "ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789"
            for character in key[1:]
        )
        or "\x00" in value
    ):
        _fail()
    try:
        if len(value.encode("utf-8")) > _MAX_TARGET_ENVIRONMENT_VALUE_BYTES:
            _fail()
    except UnicodeEncodeError:
        _fail()
    return key, value


def _target_environment_and_command(
    arguments: list[str],
) -> tuple[dict[str, str], tuple[str, ...]]:
    if len(arguments) < 8 or arguments[5] != "--target-environment-count":
        _fail()
    count = _canonical_count(arguments[6])
    cursor = 7
    entries: list[tuple[str, str]] = []
    for _ in range(count):
        if cursor + 2 >= len(arguments) or arguments[cursor] != "--target-environment":
            _fail()
        entries.append(
            _target_environment_entry(
                arguments[cursor + 1],
                arguments[cursor + 2],
            )
        )
        cursor += 3
    if (
        cursor >= len(arguments)
        or arguments[cursor] != "--"
        or cursor + 1 >= len(arguments)
        or tuple(sorted(set(entries))) != tuple(entries)
        or len({key for key, _value in entries}) != len(entries)
    ):
        _fail()
    return dict(entries), tuple(arguments[cursor + 1 :])


def _require_closed_descriptor_tail() -> None:
    try:
        entries = os.listdir("/proc/self/fd")
    except OSError:
        _fail()
    for name in entries:
        if not name.isascii() or not name.isdigit():
            _fail()
        descriptor = int(name)
        if descriptor <= 3:
            continue
        try:
            os.fstat(descriptor)
        except OSError as exc:
            if exc.errno == errno.EBADF:
                continue
            _fail()
        _fail()
    try:
        for descriptor in range(4):
            os.fstat(descriptor)
    except OSError:
        _fail()


def _pin_command_and_close_operator_descriptors(command_descriptor: int) -> None:
    """Install the target at fd 3 and remove every higher capability.

    ``dup2(fd, fd, inheritable=False)`` maps to ``dup3`` on CPython and Linux
    rejects that same-descriptor operation with ``EINVAL``.  Set ``FD_CLOEXEC``
    directly when the pinned command already occupies the handoff descriptor.
    """

    if command_descriptor == 3:
        os.set_inheritable(3, False)
    else:
        os.dup2(command_descriptor, 3, inheritable=False)
    _syscall(
        _CLOSE_RANGE,
        ctypes.c_uint(4),
        ctypes.c_uint(_CLOSE_RANGE_MAX_FD),
        ctypes.c_uint(0),
    )


def _main() -> None:
    if (
        sys.platform != "linux"
        or os.name != "posix"
        or os.uname().machine not in {"x86_64", "aarch64"}
        or len(sys.argv) < 8
        or sys.argv[1] != "--command-fd"
        or sys.argv[3] != "--cwd-fd"
        or os.execve not in os.supports_fd
    ):
        _fail()
    command_descriptor = _canonical_descriptor(sys.argv[2])
    cwd_descriptor = _canonical_descriptor(sys.argv[4])
    target_environment, command = _target_environment_and_command(sys.argv)
    if command_descriptor == cwd_descriptor or not command:
        _fail()
    try:
        command_metadata = os.fstat(command_descriptor)
        cwd_metadata = os.fstat(cwd_descriptor)
        if (
            not stat.S_ISREG(command_metadata.st_mode)
            or not command_metadata.st_mode & 0o111
            or not stat.S_ISDIR(cwd_metadata.st_mode)
        ):
            _fail()
        os.fchdir(cwd_descriptor)
        _pin_command_and_close_operator_descriptors(command_descriptor)
        pinned = os.fstat(3)
        if (pinned.st_dev, pinned.st_ino) != (
            command_metadata.st_dev,
            command_metadata.st_ino,
        ):
            _fail()
        _require_closed_descriptor_tail()
        os.execve(3, command, target_environment)
    except (OSError, OverflowError, ValueError):
        _fail()
    _fail()


if __name__ == "__main__":
    _main()
