"""Descriptor-bound filesystem custody and durability primitives."""

from __future__ import annotations

import ctypes
import errno
import fcntl
import os
import sys
from typing import Final


_DARWIN_ACL_TYPE_EXTENDED: Final = 0x00000100

if sys.platform == "darwin":
    _DARWIN_LIBC = ctypes.CDLL(None, use_errno=True)
    _DARWIN_ACL_GET_FD_NP = _DARWIN_LIBC.acl_get_fd_np
    _DARWIN_ACL_GET_FD_NP.argtypes = (ctypes.c_int, ctypes.c_int)
    _DARWIN_ACL_GET_FD_NP.restype = ctypes.c_void_p
    _DARWIN_ACL_FREE = _DARWIN_LIBC.acl_free
    _DARWIN_ACL_FREE.argtypes = (ctypes.c_void_p,)
    _DARWIN_ACL_FREE.restype = ctypes.c_int
else:
    _DARWIN_ACL_GET_FD_NP = None
    _DARWIN_ACL_FREE = None


def require_no_extended_darwin_acl_v2(
    descriptor: int,
    *,
    label: str,
) -> None:
    """Reject named/inherited Darwin ACL authority omitted by mode bits."""

    if sys.platform != "darwin":
        return
    if type(descriptor) is not int or descriptor < 0 or type(label) is not str or not label:
        raise ValueError("Darwin ACL check arguments are invalid")
    assert _DARWIN_ACL_GET_FD_NP is not None
    assert _DARWIN_ACL_FREE is not None
    ctypes.set_errno(0)
    acl = _DARWIN_ACL_GET_FD_NP(descriptor, _DARWIN_ACL_TYPE_EXTENDED)
    if not acl:
        error_number = ctypes.get_errno()
        if error_number == errno.ENOENT:
            return
        raise OSError(
            error_number or errno.EIO,
            f"{label} extended ACL state could not be established",
        )
    ctypes.set_errno(0)
    free_result = _DARWIN_ACL_FREE(acl)
    if free_result != 0:
        error_number = ctypes.get_errno()
        raise OSError(
            error_number or errno.EIO,
            f"{label} extended ACL state could not be released safely",
        )
    raise OSError(f"{label} carries a nontrivial Darwin extended ACL")


def durable_sync_v2(descriptor: int) -> None:
    """Flush one file/directory, including Darwin's drive-cache barrier."""

    os.fsync(descriptor)
    if sys.platform == "darwin":
        full_sync = getattr(fcntl, "F_FULLFSYNC", None)
        if type(full_sync) is not int:
            raise OSError("Darwin F_FULLFSYNC is unavailable")
        fcntl.fcntl(descriptor, full_sync)


__all__ = ["durable_sync_v2", "require_no_extended_darwin_acl_v2"]
