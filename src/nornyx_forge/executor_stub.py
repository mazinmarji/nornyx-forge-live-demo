"""The stub provider: what a started process sees, reported as one JSON line.

WHAT THIS IS. A stand-in for a provider, started where a provider would be:
it reports its token (user, logon SID, enabled groups, elevation), its window
station and desktop, its environment's names, whether each secret it was
told to look for is set, whether `user32` and `ole32` load and initialise,
and where the ProgramData known folder resolves. It writes one JSON object
to stdout and exits 0. What fails is reported as data, never raised: a
process whose desktop it cannot use is exactly what it is for.

IT NEVER PRINTS A VALUE. For a secret it reports only that the name is set
and the value's length. Its environment is reported by name.

IT IS RUN FROM ITS SOURCE. It imports only the standard library and is
started as `python -I -S -c <this file's text> NAME...`, so the account
that runs it needs to read the interpreter and nothing of this repository.
Windows only.
"""

from __future__ import annotations

import json
import os
import sys


def _report() -> dict:
    import ctypes  # noqa: PLC0415 - Windows only
    from ctypes import wintypes  # noqa: PLC0415

    report: dict = {"pid": os.getpid()}
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    advapi.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                                        ctypes.POINTER(wintypes.HANDLE)]
    advapi.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                           wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    advapi.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p,
                                              ctypes.POINTER(ctypes.c_wchar_p)]

    def sid_text(sid: int) -> str:
        text = ctypes.c_wchar_p()
        if not advapi.ConvertSidToStringSidW(sid, ctypes.byref(text)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return str(text.value)
        finally:
            kernel.LocalFree(text)

    def token_bytes(token: int, info_class: int) -> ctypes.Array:
        size = wintypes.DWORD()
        advapi.GetTokenInformation(token, info_class, None, 0, ctypes.byref(size))
        buffer = ctypes.create_string_buffer(size.value)
        if not advapi.GetTokenInformation(token, info_class, buffer, size, ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        return buffer

    try:
        token = wintypes.HANDLE()
        if not advapi.OpenProcessToken(kernel.GetCurrentProcess(), 0x0008, ctypes.byref(token)):
            raise ctypes.WinError(ctypes.get_last_error())
        pointer = ctypes.sizeof(ctypes.c_void_p)
        user = token_bytes(token, 1)
        groups_raw = token_bytes(token, 2)
        count = wintypes.DWORD.from_buffer(groups_raw).value
        groups, logon_sid = [], None
        for n in range(count):
            at = pointer + n * 2 * pointer
            sid = ctypes.c_void_p.from_buffer(groups_raw, at).value
            attributes = wintypes.DWORD.from_buffer(groups_raw, at + pointer).value
            text = sid_text(sid)
            if attributes & 0xC0000000 == 0xC0000000:
                logon_sid = text
            if attributes & 0x4:
                groups.append(text)
        report["token"] = {
            "user": sid_text(ctypes.c_void_p.from_buffer(user, 0).value),
            "logon_sid": logon_sid,
            "groups": sorted(groups),
            "elevated": bool(wintypes.DWORD.from_buffer(token_bytes(token, 20)).value),
        }
        kernel.CloseHandle(token)
    except OSError as e:
        report["token"] = {"error": f"{type(e).__name__}: {e}"}

    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.GetProcessWindowStation.restype = wintypes.HANDLE
        user32.GetThreadDesktop.restype = wintypes.HANDLE
        user32.GetThreadDesktop.argtypes = [wintypes.DWORD]
        user32.GetUserObjectInformationW.argtypes = [wintypes.HANDLE, ctypes.c_int,
                                                     ctypes.c_void_p, wintypes.DWORD,
                                                     ctypes.POINTER(wintypes.DWORD)]

        def object_name(handle: int) -> str | None:
            buffer = ctypes.create_unicode_buffer(256)
            needed = wintypes.DWORD()
            if not handle or not user32.GetUserObjectInformationW(
                    handle, 2, buffer, ctypes.sizeof(buffer), ctypes.byref(needed)):
                return None
            return buffer.value

        report["user32"] = "loaded"
        report["station"] = object_name(user32.GetProcessWindowStation())
        report["desktop"] = object_name(user32.GetThreadDesktop(kernel.GetCurrentThreadId()))
    except OSError as e:
        report["user32"] = f"{type(e).__name__}: {e}"

    try:
        ole32 = ctypes.WinDLL("ole32", use_last_error=True)
        ole32.CoInitializeEx.restype = ctypes.c_long
        ole32.CoInitializeEx.argtypes = [ctypes.c_void_p, wintypes.DWORD]
        result = ole32.CoInitializeEx(None, 0)
        report["ole32"] = "initialised" if result in (0, 1) else f"HRESULT {result & 0xFFFFFFFF:#010x}"
    except OSError as e:
        report["ole32"] = f"{type(e).__name__}: {e}"

    try:
        class GUID(ctypes.Structure):
            _fields_ = [("a", wintypes.DWORD), ("b", wintypes.WORD), ("c", wintypes.WORD),
                        ("d", ctypes.c_ubyte * 8)]

        program_data = GUID(0x62AB5D82, 0xFDC1, 0x4DC3,
                            (ctypes.c_ubyte * 8)(0xA9, 0xDD, 0x07, 0x0D, 0x1D, 0x49, 0x5D, 0x97))
        shell = ctypes.WinDLL("shell32", use_last_error=True)
        shell.SHGetKnownFolderPath.restype = ctypes.c_long
        shell.SHGetKnownFolderPath.argtypes = [ctypes.POINTER(GUID), wintypes.DWORD,
                                               wintypes.HANDLE,
                                               ctypes.POINTER(ctypes.c_wchar_p)]
        path = ctypes.c_wchar_p()
        result = shell.SHGetKnownFolderPath(ctypes.byref(program_data), 0, None,
                                            ctypes.byref(path))
        if result == 0:
            report["program_data"] = path.value
            ctypes.WinDLL("ole32").CoTaskMemFree(path)
        else:
            report["program_data"] = f"HRESULT {result & 0xFFFFFFFF:#010x}"
    except OSError as e:
        report["program_data"] = f"{type(e).__name__}: {e}"
    return report


def main(secret_names: list[str]) -> int:
    report = {"environment": sorted(os.environ)}
    report["secrets"] = {name: {"set": name in os.environ,
                                "length": len(os.environ.get(name, ""))}
                         for name in secret_names}
    if sys.platform == "win32":
        report.update(_report())
    sys.stdout.write(json.dumps(report, sort_keys=True) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
