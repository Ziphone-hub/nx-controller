#!/usr/bin/env python3
"""Use the Netis archive normalizer for both the Builder and the kit CLI."""

import ctypes
import io
import runpy
import sys
from ctypes import wintypes
from pathlib import Path


root = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1]))
script = root / "engine" / "netis-nx31-buildkit" / "validate-backup.py"
normalizer = runpy.run_path(str(script))
validate = normalizer["validate"]


def sanitize(source, destination):
    source = Path(source)
    if source.suffix.lower() != ".dpapi":
        return normalizer["sanitize"](source, destination)
    if sys.platform != "win32":
        raise ValueError("Архив DPAPI открывается в Windows под тем же профилем, в котором он был сохранён.")
    if not 0 < source.stat().st_size <= 257 * 1024 * 1024:
        raise ValueError("Некорректный размер защищённого архива.")

    class Blob(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("data", ctypes.c_void_p)]

    encrypted = ctypes.create_string_buffer(source.read_bytes())
    original = Blob(ctypes.sizeof(encrypted) - 1, ctypes.addressof(encrypted))
    decrypted = Blob()
    unprotect = ctypes.WinDLL("crypt32", use_last_error=True).CryptUnprotectData
    unprotect.argtypes = [ctypes.POINTER(Blob), *[ctypes.c_void_p] * 4, wintypes.DWORD, ctypes.POINTER(Blob)]
    unprotect.restype = wintypes.BOOL
    free = ctypes.WinDLL("kernel32", use_last_error=True).LocalFree
    free.argtypes = [ctypes.c_void_p]
    free.restype = ctypes.c_void_p
    if not unprotect(ctypes.byref(original), None, None, None, None, 1, ctypes.byref(decrypted)):
        raise ValueError("Windows не смогла открыть архив DPAPI под текущим профилем.")
    try:
        with io.BytesIO(ctypes.string_at(decrypted.data, decrypted.size)) as stream:
            try:
                return normalizer["sanitize"](stream, destination)
            finally:
                with stream.getbuffer() as plaintext:
                    address = ctypes.addressof(ctypes.c_ubyte.from_buffer(plaintext))
                    ctypes.memset(address, 0, len(plaintext))
    finally:
        ctypes.memset(decrypted.data, 0, decrypted.size)
        free(decrypted.data)


if __name__ == "__main__":
    normalizer["main"]()
