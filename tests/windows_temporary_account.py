"""A temporary local account for the launch platform's real-Windows tests.

It is made ONLY on a GitHub-hosted runner, with an elevated token, when the
job sets NORNYX_FORGE_TEMPORARY_ACCOUNT_TESTS=1 (`refusal` says why not
otherwise). Anywhere else the tests that need it skip, and nothing is made.

The account is a member of Users only, holds the batch logon right, which is
granted to it by name and removed again, and has a random password that is
never written anywhere. On leaving, its right, the account and any profile it
left are removed.
"""

from __future__ import annotations

import os
import secrets
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

GATE = "NORNYX_FORGE_TEMPORARY_ACCOUNT_TESTS"


def refusal() -> str | None:
    """Why no temporary account may be made here, or None where one may."""
    if sys.platform != "win32":
        return "a temporary local account exists only on Windows"
    if os.environ.get(GATE) != "1":
        return f"only a CI job that sets {GATE}=1 makes a temporary local account"
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get(
            "RUNNER_ENVIRONMENT") != "github-hosted":
        return "a temporary local account is made only on a GitHub-hosted runner"
    from nornyx_forge.executor_windows_launch import _api, token_facts_of  # noqa: PLC0415

    w = _api()
    token = w.HANDLE()
    if not w.advapi.OpenProcessToken(w.kernel.GetCurrentProcess(), 0x0008,
                                     w.ctypes.byref(token)):
        return "this process's token could not be read"
    try:
        if not token_facts_of(token).elevated:
            return "making a local account needs an elevated token"
    finally:
        w.kernel.CloseHandle(token)
    return None


@dataclass(frozen=True)
class Account:
    name: str
    sid: str
    password: str


def _api() -> Any:
    import ctypes  # noqa: PLC0415
    from ctypes import wintypes  # noqa: PLC0415
    from types import SimpleNamespace  # noqa: PLC0415

    c_void_p, DWORD = ctypes.c_void_p, wintypes.DWORD
    P = ctypes.POINTER

    class USER_INFO_1(ctypes.Structure):  # noqa: N801
        _fields_ = [("name", wintypes.LPWSTR), ("password", wintypes.LPWSTR),
                    ("password_age", DWORD), ("priv", DWORD), ("home_dir", wintypes.LPWSTR),
                    ("comment", wintypes.LPWSTR), ("flags", DWORD),
                    ("script_path", wintypes.LPWSTR)]

    class LSA_UNICODE_STRING(ctypes.Structure):  # noqa: N801
        _fields_ = [("Length", wintypes.USHORT), ("MaximumLength", wintypes.USHORT),
                    ("Buffer", wintypes.LPWSTR)]

    class LSA_OBJECT_ATTRIBUTES(ctypes.Structure):  # noqa: N801
        _fields_ = [("Length", wintypes.ULONG), ("RootDirectory", wintypes.HANDLE),
                    ("ObjectName", c_void_p), ("Attributes", wintypes.ULONG),
                    ("SecurityDescriptor", c_void_p), ("SecurityQualityOfService", c_void_p)]

    net = ctypes.WinDLL("netapi32", use_last_error=True)
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    userenv = ctypes.WinDLL("userenv", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    net.NetUserAdd.argtypes = [wintypes.LPCWSTR, DWORD, P(USER_INFO_1), P(DWORD)]
    net.NetUserAdd.restype = DWORD
    net.NetUserDel.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
    net.NetUserDel.restype = DWORD
    advapi.LookupAccountNameW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, c_void_p,
                                          P(DWORD), wintypes.LPWSTR, P(DWORD), P(DWORD)]
    advapi.ConvertSidToStringSidW.argtypes = [c_void_p, P(ctypes.c_wchar_p)]
    advapi.LsaOpenPolicy.argtypes = [c_void_p, P(LSA_OBJECT_ATTRIBUTES), DWORD, P(c_void_p)]
    advapi.LsaOpenPolicy.restype = wintypes.LONG
    advapi.LsaAddAccountRights.argtypes = [c_void_p, c_void_p, P(LSA_UNICODE_STRING),
                                           wintypes.ULONG]
    advapi.LsaAddAccountRights.restype = wintypes.LONG
    advapi.LsaRemoveAccountRights.argtypes = [c_void_p, c_void_p, wintypes.BOOLEAN,
                                              P(LSA_UNICODE_STRING), wintypes.ULONG]
    advapi.LsaRemoveAccountRights.restype = wintypes.LONG
    advapi.LsaClose.argtypes = [c_void_p]
    advapi.LsaNtStatusToWinError.argtypes = [wintypes.LONG]
    advapi.LsaNtStatusToWinError.restype = wintypes.ULONG
    userenv.DeleteProfileW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR]
    kernel.LocalFree.argtypes = [c_void_p]
    return SimpleNamespace(ctypes=ctypes, DWORD=DWORD, USER_INFO_1=USER_INFO_1,
                           LSA_UNICODE_STRING=LSA_UNICODE_STRING,
                           LSA_OBJECT_ATTRIBUTES=LSA_OBJECT_ATTRIBUTES,
                           net=net, advapi=advapi, userenv=userenv, kernel=kernel)


def _status(w: Any, status: int) -> None:
    if status:
        raise w.ctypes.WinError(w.advapi.LsaNtStatusToWinError(status))


@contextmanager
def temporary_account(right: str = "SeBatchLogonRight") -> Iterator[Account]:
    reason = refusal()
    if reason is not None:
        raise RuntimeError(reason)
    w = _api()
    ctypes = w.ctypes
    name = f"nxrun{secrets.token_hex(4)}"
    password = f"{secrets.token_urlsafe(18)}Aa1!"
    info = w.USER_INFO_1(name, password, 0, 1, None, None, 0x0001 | 0x10000, None)
    code = w.net.NetUserAdd(None, 1, ctypes.byref(info), None)
    if code:
        raise ctypes.WinError(code)
    policy = ctypes.c_void_p()
    try:
        sid = ctypes.create_string_buffer(256)
        sid_size, domain_size, use = w.DWORD(256), w.DWORD(256), w.DWORD()
        domain = ctypes.create_unicode_buffer(256)
        if not w.advapi.LookupAccountNameW(None, name, sid, ctypes.byref(sid_size), domain,
                                           ctypes.byref(domain_size), ctypes.byref(use)):
            raise ctypes.WinError(ctypes.get_last_error())
        text = ctypes.c_wchar_p()
        if not w.advapi.ConvertSidToStringSidW(sid, ctypes.byref(text)):
            raise ctypes.WinError(ctypes.get_last_error())
        sid_text = str(text.value)
        w.kernel.LocalFree(text)
        attributes = w.LSA_OBJECT_ATTRIBUTES()
        attributes.Length = ctypes.sizeof(attributes)
        # POLICY_LOOKUP_NAMES | POLICY_CREATE_ACCOUNT
        _status(w, w.advapi.LsaOpenPolicy(None, ctypes.byref(attributes), 0x0800 | 0x0010,
                                          ctypes.byref(policy)))
        buffer = ctypes.create_unicode_buffer(right)
        granted = w.LSA_UNICODE_STRING(len(right) * 2, (len(right) + 1) * 2,
                                       ctypes.cast(buffer, ctypes.c_wchar_p))
        _status(w, w.advapi.LsaAddAccountRights(policy, sid, ctypes.byref(granted), 1))
        try:
            yield Account(name, sid_text, password)
        finally:
            w.advapi.LsaRemoveAccountRights(policy, sid, True, None, 0)
    finally:
        if policy.value:
            w.advapi.LsaClose(policy)
        w.net.NetUserDel(None, name)
        if "sid_text" in locals():
            w.userenv.DeleteProfileW(sid_text, None, None)
