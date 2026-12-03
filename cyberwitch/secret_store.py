"""Protect API keys at rest.

On Windows the keys are encrypted with DPAPI (CryptProtectData), bound to the
current Windows user account: another user, or a copy of the database on
another machine, cannot decrypt them. Elsewhere a reversible encoding is used
and the README documents the limitation.
"""
from __future__ import annotations

import base64
import sys

PREFIX_DPAPI = "dpapi:"
PREFIX_PLAIN = "b64:"


def _dpapi(data: bytes, protect: bool) -> bytes:
    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    buf = ctypes.create_string_buffer(data, len(data))
    blob_in = DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = DATA_BLOB()
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    ok = fn(ctypes.byref(blob_in), None, None, None, None, 0x01, ctypes.byref(blob_out))
    if not ok:
        raise OSError("DPAPI failure")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def protect(value: str) -> str:
    if not value:
        return ""
    raw = value.encode("utf-8")
    if sys.platform == "win32":
        try:
            return PREFIX_DPAPI + base64.b64encode(_dpapi(raw, True)).decode()
        except OSError:
            pass
    return PREFIX_PLAIN + base64.b64encode(raw).decode()


def unprotect(stored: str | None) -> str:
    if not stored:
        return ""
    try:
        if stored.startswith(PREFIX_DPAPI):
            return _dpapi(base64.b64decode(stored[len(PREFIX_DPAPI):]), False).decode("utf-8")
        if stored.startswith(PREFIX_PLAIN):
            return base64.b64decode(stored[len(PREFIX_PLAIN):]).decode("utf-8")
    except (OSError, ValueError):
        return ""
    return ""
