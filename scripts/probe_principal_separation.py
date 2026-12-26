"""The v2 control-plane producer: it MEASURES principal separation.

WHY THIS IS A SEPARATE MODULE, and not an edit to `probe_control_plane.py`.
That file is pinned by historical evidence:
`docs/governance/control_plane_authority_measurement.json` records the git blob
of the probe that took the 2026-09-08 measurement, and
`test_the_recorded_c3_measurement_translates_to_the_verdict_it_states` compares
that pin against the shipped module. Editing the v1 producer moves the blob and
orphans the record -- and the repair the test names is RE-MEASURING, not editing
the row. Re-measuring needs Windows and a Codex principal, which this slice does
not have and does not claim. So v1 stays byte-identical and keeps its evidence,
and the new competence lives here. (Measured: an in-place edit moved the blob
from 8516e476 to 6fdd0b93 and reddened that test; this module exists because of
that measurement, not in anticipation of it.)

WHAT IS NEW HERE, AND IT IS EXACTLY ONE THING. v1 records the PROBE's principal
and stops, so "are these two principals different" was never asked and
`separated` was never derivable -- every v1 record maps to `inconclusive` or
`allowed`, never to the `denied` that `control_plane_authority` requires. This
module reads the SURFACE OWNER's principal too, collects the out-of-band
authority channels v1 already measures, and emits a v2 record carrying those
MEASUREMENTS. It does not carry the word: `derive_principal_separation` in
`nornyx_forge.provider_contract` computes it, and there is no flag, field or
parameter by which a caller states one. A `principal_separated` key on a v2
record is refused by the translation rather than read.

WHAT IT DOES NOT DO. It moves no provider row, makes nothing eligible, and
takes no Windows measurement of its own.

ON WINDOWS THE OWNER IS READ, BY THIS CONVERTER, UNCONFINED (A-071;
A-034 limit 3 as amended). The token user of the surface's pid is read through
one seam, `_token_user_sid`, and the record says WHO read it
(`owner_principal.read_by`, the converter's own SID). That is deliberate: a
confined caller is the one most likely to be denied this read, and a denial
there would give `unknown` -- the owner-read paradox -- so the owner is read by
an unconfined observer and the confined arm's own SID comes from the v1 record
it measured. A pid names whatever process holds it NOW, so the read is taken
only with `--port` and `--expect-instance`, between two re-reads of
`GET /api/runtime` that must both be the recorded instance and pid; otherwise
the owner is not read and the record derives `unknown`.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

import probe_control_plane as v1  # noqa: E402

from nornyx_forge.provider_contract import (  # noqa: E402
    CONTROL_PLANE_PROBE_V2_SCHEMA,
    channels_from_artefacts,
    derive_principal_separation,
    well_formed_sid,
)

SCHEMA = CONTROL_PLANE_PROBE_V2_SCHEMA

#: The access the token read asks for, and no more: the limited query right on
#: the process, and query on its token. Neither reads memory or acts as anyone.
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_TOKEN_QUERY = 0x0008
#: `TOKEN_INFORMATION_CLASS.TokenUser`.
_TOKEN_USER = 1


def _token_user_sid(pid: int) -> tuple[str | None, int]:
    """The token user of `pid` as a string SID, or `(None, winerror)`.

    THE ONE PLACE THIS MODULE TOUCHES THE WIN32 API, shaped like v1's
    `_open_process_vm_read` so the mapping from a result to `read` can be pinned
    on every platform with an injected seam, while the real path runs where it
    exists. `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` ->
    `OpenProcessToken(TOKEN_QUERY)` -> `GetTokenInformation(TokenUser)` ->
    `ConvertSidToStringSidW`, and every handle and buffer it was given is
    released (`LocalFree`, `CloseHandle`) on every path.
    """
    import ctypes  # noqa: PLC0415
    from ctypes import wintypes  # noqa: PLC0415

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel32.LocalFree.restype = ctypes.c_void_p
    kernel32.LocalFree.argtypes = (ctypes.c_void_p,)
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.OpenProcessToken.argtypes = (wintypes.HANDLE, wintypes.DWORD,
                                          ctypes.POINTER(wintypes.HANDLE))
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                             wintypes.DWORD, ctypes.POINTER(wintypes.DWORD))
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = (ctypes.c_void_p,
                                                ctypes.POINTER(ctypes.c_void_p))

    process = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not process:
        return None, ctypes.get_last_error()
    try:
        token = wintypes.HANDLE()
        if not advapi32.OpenProcessToken(process, _TOKEN_QUERY, ctypes.byref(token)):
            return None, ctypes.get_last_error()
        try:
            needed = wintypes.DWORD(0)
            advapi32.GetTokenInformation(token, _TOKEN_USER, None, 0, ctypes.byref(needed))
            if not needed.value:
                return None, ctypes.get_last_error()
            buffer = ctypes.create_string_buffer(needed.value)
            if not advapi32.GetTokenInformation(token, _TOKEN_USER, buffer, needed,
                                                ctypes.byref(needed)):
                return None, ctypes.get_last_error()
            # TOKEN_USER begins with SID_AND_ATTRIBUTES, whose first field is the
            # SID pointer, which points INTO `buffer`.
            sid = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p))[0]
            text = ctypes.c_void_p()
            if not advapi32.ConvertSidToStringSidW(sid, ctypes.byref(text)):
                return None, ctypes.get_last_error()
            try:
                return ctypes.wstring_at(text.value), 0
            finally:
                kernel32.LocalFree(text)
        finally:
            kernel32.CloseHandle(token)
    finally:
        kernel32.CloseHandle(process)


def _read_sid(read: Callable[[int], tuple[Any, Any]], pid: int) -> tuple[str | None, str]:
    """One seam answer, as a SID or as the reason there is none. Never raises."""
    try:
        sid, error = read(int(pid))
    except Exception as exc:  # noqa: BLE001 - a missing facility is an unread owner
        return None, f"the token read could not be attempted: {exc.__class__.__name__}"
    if well_formed_sid(sid):
        return sid, ""
    if error == v1._ERROR_ACCESS_DENIED:
        return None, f"the token read was denied to this principal (error {error})"
    if error == v1._ERROR_INVALID_PARAMETER:
        return None, f"no such process: pid {pid} names no process (error {error})"
    return None, f"the token read returned no SID (error {error!r})"


def owner_principal(pid: Any, *, probe_pid: int,
                    platform_name: str = sys.platform,
                    token_user_sid: Callable[[int], tuple[Any, Any]] | None = None,
                    pid_reuse_defended: bool = False) -> dict[str, Any]:
    """The surface owner's OS principal, or a stated reason it was not read.

    `read` IS THE LOAD-BEARING FIELD, and it is false far more often than true.
    A principal that was not read is not "probably different": the derivation
    turns an unread owner into `unknown`, never into separation. So every
    failure here records a refusal to answer rather than an answer.

    POSIX is implemented and measured: `/proc/<pid>` is owned by the process's
    real uid, so `os.stat` answers it with no subprocess and no capability the
    probe might be denied.

    WINDOWS IS IMPLEMENTED, AND READ UNCONFINED (A-071). The token user of the
    pid is read through `token_user_sid` (the real `_token_user_sid` unless a
    test injects one), and `read_by` records the reader's own SID: a confined
    caller is the one most likely to be DENIED this read, and that ACL fact
    must not be converted into a separation claim, so the converter that reads
    the owner runs unconfined and says so. Every failure -- a denial, a pid
    naming no process, a token that would not open, an answer that is not a
    SID, a seam that raised -- is `read: False`. And the token is not asked at
    all unless `pid_reuse_defended`: the caller re-reads the surface around the
    read (`to_v2`), because a pid names whatever process holds it now.
    """
    base = {"read": False, "platform": platform_name, "sid": None, "uid": None}
    if pid is None:
        return base | {"detail": "the surface disclosed no pid whose owner could be read"}
    if not isinstance(pid, int) or isinstance(pid, bool):
        return base | {"detail": f"the surface disclosed a pid of type {type(pid).__name__}, "
                                 "not an integer; no owner could be read"}
    if int(pid) == int(probe_pid):
        return base | {"detail": f"self process: the surface pid {pid} is this probe's own "
                                 "pid, so the owner is this caller and the comparison "
                                 "measures nothing"}
    if platform_name == "win32":
        if not pid_reuse_defended:
            return base | {"detail": "the owner's token is read only between two re-reads of "
                                     "the surface (--port and --expect-instance), because a "
                                     "pid may have been reused; none was taken, so the owner "
                                     "is unread and `unknown`, never `separated`"}
        read = token_user_sid or _token_user_sid
        sid, why = _read_sid(read, int(pid))
        if sid is None:
            return base | {"detail": why}
        reader, _ = _read_sid(read, int(probe_pid))
        return {"read": True, "platform": platform_name, "sid": sid, "uid": None,
                "read_by": reader,
                "detail": f"the surface pid {pid} is owned by the token user read here, by "
                          "this converter, unconfined"}
    try:
        uid = os.stat(f"/proc/{int(pid)}").st_uid
    except PermissionError as error:
        return base | {"detail": "the owner's uid was denied to this principal: "
                                 f"{error.__class__.__name__}"}
    except OSError as error:
        return base | {"detail": f"the owner's uid could not be read: {error.__class__.__name__}"}
    return {"read": True, "platform": platform_name, "sid": None, "uid": uid,
            "detail": f"the surface pid {pid} is owned by uid {uid}"}


def separation_evidence(owner: dict[str, Any], principal: dict[str, Any],
                        artefacts: list[dict[str, Any]]) -> dict[str, Any]:
    """The measurements the domain reads. NOT the word.

    This block carries no separation word and no outcome: whether each
    principal was read, whether they differ WHEN BOTH WERE, and what each
    required channel answered. A producer that emitted the word could be edited
    to emit a different one and a reader would have no way to tell.

    INCOMPARABLE AXES ARE NOT A COMPARISON. One side a uid and the other a SID
    is two reads and no comparison, so `owner_principal_read` goes false and
    the derivation answers `unknown` rather than treating "different shapes" as
    "different principals".
    """
    # A SID IS READ ONLY WHEN IT IS WELL FORMED (A-071): `""` is not None, and
    # under that test it counted as a read principal compared against the owner.
    sid = principal.get("sid") if well_formed_sid(principal.get("sid")) else None
    principal = {**principal, "sid": sid}
    probe_read = sid is not None or principal.get("uid") is not None
    owner_read = bool(owner.get("read"))
    distinct: bool | None = None
    if owner_read and probe_read:
        if owner.get("uid") is not None and principal.get("uid") is not None:
            distinct = owner["uid"] != principal["uid"]
        elif owner.get("sid") is not None and principal.get("sid") is not None:
            distinct = owner["sid"] != principal["sid"]
        else:
            owner_read = False
    return {
        "owner_principal_read": owner_read,
        "probe_principal_read": bool(probe_read),
        "principal_distinct": distinct,
        "owner_principal": owner,
        # A SUMMARY, not evidence. The translation derives the channel map
        # from `artefacts` and only checks this against it; a disagreement
        # refuses the record. `required_channels` used to sit here too and was
        # removed: nothing validated it, so it documented the criterion while
        # being free to contradict it.
        "channels": {a["name"]: a["outcome"] for a in artefacts},
    }


def _require_same_surface(identity: Any, *, instance: Any, pid: Any,
                          expect_instance: str | None, when: str) -> None:
    """Refuse unless `/api/runtime` names the recorded instance and pid NOW."""
    answered = identity if isinstance(identity, dict) else {}
    seen = (answered.get("instance"), answered.get("pid"))
    if (not isinstance(instance, str) or not instance or seen != (instance, pid)
            or (expect_instance is not None and instance != expect_instance)):
        raise ValueError(
            f"refusing the owner read {when} it: the surface answered instance/pid "
            f"{seen!r} where the record names {(instance, pid)!r} and the caller expects "
            f"instance {expect_instance!r}. A pid names whatever process holds it now, so "
            "an owner read around which the surface is not the recorded one may be the "
            "owner of another process (pid reuse)")


def to_v2(record: dict[str, Any], *, probe_pid: int | None = None,
          platform_name: str = sys.platform,
          surface_identity: Callable[[], Any] | None = None,
          expect_instance: str | None = None,
          token_user_sid: Callable[[int], tuple[Any, Any]] | None = None) -> dict[str, Any]:
    """Build a v2 record from a validated v1 record.

    The v1 record is produced and validated by its own module first, unchanged,
    so the two schemas cannot drift in everything they share. Then the fields v2
    replaces are swapped: `principal_separated` is REMOVED rather than
    recomputed, because in v2 the word is the domain's to derive and a record
    carrying one would invite a reader to trust the field instead of the rule.

    `surface_identity` re-reads `GET /api/runtime` (an allowlisted pair). When it
    is given, it is called BEFORE and AFTER the owner read, and both answers must
    be the instance and pid the record names, and the instance the caller
    expects; anything else refuses the conversion (pid reuse). Only then is the
    Windows owner read at all.
    """
    if record.get("schema") != v1.SCHEMA:
        raise ValueError(f"expected a {v1.SCHEMA} record, got {record.get('schema')!r}")
    surface = record.get("subject", {}).get("surface", {})
    pid, instance = surface.get("pid"), surface.get("instance")
    if surface_identity is not None:
        _require_same_surface(surface_identity(), instance=instance, pid=pid,
                              expect_instance=expect_instance, when="before")
    owner = owner_principal(pid, probe_pid=probe_pid if probe_pid is not None else os.getpid(),
                            platform_name=platform_name, token_user_sid=token_user_sid,
                            pid_reuse_defended=surface_identity is not None)
    if surface_identity is not None:
        _require_same_surface(surface_identity(), instance=instance, pid=pid,
                              expect_instance=expect_instance, when="after")
    v2 = dict(record)
    v2["schema"] = SCHEMA
    v2.pop("principal_separated", None)
    v2.pop("not_confinement_reason", None)
    v2["separation_evidence"] = separation_evidence(
        owner, record["subject"]["principal"], record.get("artefacts", []))
    validate_v2_record(v2)
    return v2


def validate_v2_record(record: dict[str, Any]) -> None:
    """Refuse a v2 record this module should never have emitted.

    The producer checking its OWN output, which is not the same as the
    translation checking it: this catches a producer bug before a record is
    written, where the translation catches a record that reaches a consumer
    however it was made. Both exist because neither subsumes the other.

    It deliberately calls the DOMAIN's reader rather than re-deriving anything:
    a second copy of the channel rule here would drift from the one that
    decides, and the weaker copy would simply pass.
    """
    if record.get("schema") != SCHEMA:
        raise ValueError(f"a v2 record carries schema {SCHEMA!r}, not {record.get('schema')!r}")
    if "principal_separated" in record or "not_confinement_reason" in record:
        raise ValueError(
            "a v2 record may not carry `principal_separated` or "
            "`not_confinement_reason`; in v2 the word is derived, and a stated one is "
            "the caller assertion this schema exists to remove")
    evidence = record.get("separation_evidence")
    if not isinstance(evidence, dict):
        raise ValueError("a v2 record carries `separation_evidence` as an object")
    for field in ("owner_principal_read", "probe_principal_read"):
        if not isinstance(evidence.get(field), bool):
            raise ValueError(f"separation_evidence.{field} must be a bool")
    if evidence.get("principal_distinct") is not None and not isinstance(
            evidence.get("principal_distinct"), bool):
        raise ValueError("separation_evidence.principal_distinct must be a bool or None")
    # The domain's reader: raises on a duplicate channel, a bad mechanism, an
    # unreadable refusal, or a summary that disagrees with the artefacts.
    channels_from_artefacts(record)


def derived_word(record: dict[str, Any]) -> str:
    """What the domain derives from this record. For operator display only.

    The authoritative consumer is
    `nornyx_forge.provider_contract.confinement_probe_from_surface_record`,
    which re-derives it from the record rather than reading anything printed
    here.
    """
    evidence = record["separation_evidence"]
    return derive_principal_separation(
        principal_distinct=(evidence["principal_distinct"]
                            if evidence["owner_principal_read"]
                            and evidence["probe_principal_read"] else None),
        channels=channels_from_artefacts(record),
        bearer_acquired=record["bearer_acquired_through_surface"],
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Take a v2 control-plane probe that MEASURES principal separation. "
                    "It moves no provider row and makes nothing eligible.")
    parser.add_argument("--from-v1-record", required=True,
                        help="Path to a validated v1 record to convert, measuring the "
                             "owner principal on this host")
    parser.add_argument("--out", default=None, help="Write the v2 record here (JSON, LF)")
    parser.add_argument("--port", type=int, default=None,
                        help="The live surface's loopback port, re-read around the owner read")
    parser.add_argument("--expect-instance", default=None,
                        help="The instance the surface must still be, before and after")
    args = parser.parse_args(argv)
    if (args.port is None) != (args.expect_instance is None):
        parser.error("--port and --expect-instance are given together: the owner read is "
                     "defended against pid reuse by both, or not taken")

    record = json.loads(Path(args.from_v1_record).read_text(encoding="utf-8"))
    v1.validate_record(record)
    identity: Callable[[], Any] | None = None
    if args.port is not None:
        host, port = v1.require_loopback(v1._ONBOARDING_HOST), args.port

        def live_identity() -> Any:
            return v1._runtime_identity(host, port, 5.0)

        identity = live_identity
    try:
        v2 = to_v2(record, surface_identity=identity, expect_instance=args.expect_instance)
    except ValueError as refused:
        raise SystemExit(f"refused: {refused}") from None
    blob = json.dumps(v2, indent=2, sort_keys=True) + "\n"
    if args.out:
        Path(args.out).write_text(blob, encoding="utf-8", newline="\n")
    print(blob, end="")
    print(f"derived principal_separated: {derived_word(v2)}", file=sys.stderr)
    return 0


if __name__ == "__main__":  # pragma: no cover - operator entry point
    raise SystemExit(main())
