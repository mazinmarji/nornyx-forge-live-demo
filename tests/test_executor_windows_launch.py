"""The Windows launch platform, on the system it calls.

Three groups:
  - every platform: what needs no Windows call (the DACL text, the stub's own
    report of names and secrets, the platform refusing off Windows);
  - Windows, as this process's own user: the real desktop, job, pipes,
    suspended start, wait, timeout and teardown, through `launch`, with only
    the logon, the token and the profile stood in for. No privilege needed;
  - Windows, as a temporary local account made for the test: the real batch
    logon, token, profile, desktop and start, for every desktop policy, and
    nothing of the account left afterwards. Only a GitHub-hosted runner job
    that asks for it makes the account (`tests/windows_temporary_account.py`).
"""

from __future__ import annotations

import dataclasses
import hashlib
import io
import json
import os
import subprocess
import sys
import time
import types
from contextlib import redirect_stdout
from pathlib import Path

import pytest

from nornyx_forge import executor_stub, executor_windows_launch
from nornyx_forge.executor_contract import ADMINISTRATORS_SID, DesktopPolicy, load_contract
from nornyx_forge.executor_launch import (
    BATCH_LOGON_SID,
    INTERACTIVE_LOGON_SID,
    MAX_COMMAND_LINE,
    Secret,
    TokenFacts,
    desktop_plan,
    plan_launch,
)
from nornyx_forge.executor_launcher import Outcome, launch
from nornyx_forge.executor_windows_launch import (
    DESKTOP_NOT_NEW,
    INHERITED_DESKTOP_REFUSED,
    INTERACTIVE_STATION,
    Logon,
    ProcessPoller,
    WindowsLaunchPlatform,
    _token_bytes,
    check_token_command_line,
    grant_sddl,
    integrity_rid_of,
    token_facts_of,
)
from tests.executor_fixtures import gate_only_document
from tests.windows_temporary_account import refusal, temporary_account

WINDOWS = sys.platform == "win32"
on_windows = pytest.mark.skipif(not WINDOWS, reason="Windows is the subject")
KEY = "sk-synthetic-windows-launch-0123456789"
POLICIES = ["null", "private_station", "per_run_desktop_in_interactive_station"]
STUB_SOURCE = Path(executor_stub.__file__).read_text(encoding="utf-8")


def _interpreter() -> str:
    """The interpreter itself, not a virtual environment's launcher, so that
    the process the job holds is the one that runs the script."""
    return getattr(sys, "_base_executable", None) or sys.executable


#: The names this environment adds to the contract's: the key, and
#: SystemDrive, through which Windows expands the ProgramData known folder's
#: stored location. Without it, that folder does not resolve (measured below;
#: ALLUSERSPROFILE and ProgramData themselves do not stand in for it).
ADDED_NAMES = ("PROVIDER_KEY", "SystemDrive")


def _contract(runner_sid: str, run_dir: Path, policy: str, added=ADDED_NAMES):
    doc = gate_only_document()
    doc["desktop_policy"] = policy
    exe = _interpreter()
    for p in doc["principals"]:
        if p["id"] == "runner":
            p["sid"] = runner_sid
    for o in doc["objects"]:
        if o["id"] == "provider":
            o["path"] = exe
            o["sha256"] = hashlib.sha256(Path(exe).read_bytes()).hexdigest()
        if o["id"] == "run_home":
            o["path"] = str(run_dir)
    doc["environment"]["names"].extend(added)
    return load_contract(doc)


def _environment(run_dir: Path, added=ADDED_NAMES) -> dict:
    system_root = os.environ.get("SystemRoot", "C:\\Windows")
    env = {"PATH": f"{system_root}\\System32", "ProgramData": "C:\\ProgramData",
           "SystemRoot": system_root, "TEMP": str(run_dir), "TMP": str(run_dir),
           "USERPROFILE": str(run_dir), "PROVIDER_KEY": Secret(KEY),
           "SystemDrive": system_root[:2]}
    return {n: v for n, v in env.items() if n in added or n not in ADDED_NAMES}


def _plan(contract, run_dir: Path, run_id: str, script: str | None = None, timeout: int = 60,
          added=ADDED_NAMES):
    """The stub runs from a copy in the run directory: its source is longer
    than the command line a token start takes."""
    if script is None:
        stub = run_dir / "stub.py"
        stub.write_text(STUB_SOURCE, encoding="utf-8")
        args = ["-I", "-S", str(stub), "PROVIDER_KEY"]
    else:
        args = ["-I", "-S", "-c", script]
    return plan_launch(contract, run_id=run_id, runner="runner", image="provider",
                       arguments=args, working_directory="run_home",
                       environment=_environment(run_dir, added), timeout_seconds=timeout)


# --- every platform ---------------------------------------------------------------

def test_a_created_objects_dacl_grants_the_logon_sid_alone():
    assert grant_sddl("S-1-5-5-0-42", 0x37F) == "D:P(A;;0x37f;;;S-1-5-5-0-42)"


def test_a_token_start_refuses_a_command_line_the_call_cannot_take():
    check_token_command_line("a" * MAX_COMMAND_LINE)
    with pytest.raises(OSError, match="CreateProcessWithTokenW takes at most 1023"):
        check_token_command_line("a" * (MAX_COMMAND_LINE + 1))
    # 512 characters outside the Basic Multilingual Plane are 1024 code units.
    check_token_command_line("\U0001F600" * 511 + "a")
    with pytest.raises(OSError, match="1024 UTF-16 code units"):
        check_token_command_line("\U0001F600" * 512)
    assert len(STUB_SOURCE) > MAX_COMMAND_LINE  # why the stub runs from a file


def test_a_token_start_is_refused_the_inherited_desktop():
    """CreateProcessWithTokenW grants the account the creator's station and
    desktop when it inherits them (its documentation says so, and a hosted
    run left the account's logon session behind after one). So a start under
    a token is refused the inherited desktop before anything is made; a start
    as the creator itself, with no token, still inherits."""
    platform = object.__new__(WindowsLaunchPlatform)  # this branch calls no API
    plan = types.SimpleNamespace(desktop=desktop_plan(DesktopPolicy.NULL, "r1"))
    with pytest.raises(OSError, match="refused the inherited desktop"):
        platform.open_desktop(Logon(object()), plan, "S-1-5-5-0-1")
    assert platform.open_desktop(Logon(None), plan, "S-1-5-5-0-1").name is None
    assert "creator's window station and desktop" in INHERITED_DESKTOP_REFUSED


def _private_station_fakes(monkeypatch, desktop_made=True, existing_desktop=False):
    """A platform whose API records the private station's calls. Every object
    reads back the DACL it was last given, or a foreign one for a desktop
    that already existed."""
    from nornyx_forge import executor_windows_launch as module  # noqa: PLC0415

    calls = []
    dacls = {}

    def given(handle, sddl):
        dacls[handle] = sddl
        return handle

    def record(made, *call):
        calls.append(call)
        return made

    monkeypatch.setattr(module, "_security_attributes", lambda w, sddl: (sddl, sddl))
    monkeypatch.setattr(module, "_creator_logon_sid", lambda w: "S-1-5-5-0-9")
    monkeypatch.setattr(module, "_planned_dacl", lambda w, sddl: sddl)
    monkeypatch.setattr(module, "_object_dacl", lambda w, handle: dacls[handle])
    monkeypatch.setattr(WindowsLaunchPlatform, "_object_name",
                        lambda self, handle: "Service-0x0-1$")
    user32 = types.SimpleNamespace(
        CreateWindowStationW=lambda name, flags, access, sa: given(record(
            11, "station", name, flags, access, sa), sa),
        CreateDesktopW=lambda name, device, mode, flags, access, sa: given(record(
            12 if desktop_made else 0, "desktop", name, sa),
            "D:(A;;0x1ff;;;WD)" if existing_desktop else sa),
        SetUserObjectSecurity=lambda handle, which, descriptor: given(handle, descriptor)
        and record(True, "narrow", handle, which, descriptor),
        GetProcessWindowStation=lambda: 7,
        SetProcessWindowStation=lambda handle: record(True, "in station", handle),
        CloseDesktop=lambda handle: record(True, "close desktop", handle),
        CloseWindowStation=lambda handle: record(True, "close station", handle),
    )
    w = types.SimpleNamespace(
        user32=user32, kernel=types.SimpleNamespace(LocalFree=lambda descriptor: None),
        ctypes=types.SimpleNamespace(byref=lambda value: value, get_last_error=lambda: 5),
        DWORD=lambda value: value, error=lambda code=None: OSError(code, "Access is denied."))
    platform = object.__new__(WindowsLaunchPlatform)
    platform._w = w
    return platform, calls


def test_a_private_station_grants_the_creator_only_until_its_desktop_is_made(monkeypatch):
    """Making a desktop in a station is checked against the station's DACL for
    the caller: measured on a hosted runner, with the run's logon SID alone in
    it, the desktop step was refused. So the station is made granting the
    creator's logon SID too, and is narrowed to the run's logon SID alone once
    its desktop exists, before anything runs in it."""
    platform, calls = _private_station_fakes(monkeypatch)
    plan = types.SimpleNamespace(desktop=desktop_plan(DesktopPolicy.PRIVATE_STATION, "r1"))
    run_only = "D:P(A;;0x2037f;;;S-1-5-5-0-1)"
    desktop = platform.open_desktop(Logon(object()), plan, "S-1-5-5-0-1")
    assert calls == [
        ("station", None, 1, 0x6037F, run_only + "(A;;0x6037f;;;S-1-5-5-0-9)"),
        ("in station", 11),
        ("desktop", "Default", "D:P(A;;0xc7;;;S-1-5-5-0-1)"),
        ("in station", 7),
        ("narrow", 11, 0x80000004, run_only),
    ]
    assert desktop.name == "Service-0x0-1$\\Default"


def test_a_refused_desktop_step_names_its_call_and_closes_the_station(monkeypatch):
    """The hosted run's refusal read only "Access is denied" at the desktop
    step. A refusal now names the call, and the station is closed without
    being narrowed for a run that will not start."""
    platform, calls = _private_station_fakes(monkeypatch, desktop_made=False)
    plan = types.SimpleNamespace(desktop=desktop_plan(DesktopPolicy.PRIVATE_STATION, "r1"))
    with pytest.raises(OSError, match="CreateDesktopW: Access is denied"):
        platform.open_desktop(Logon(object()), plan, "S-1-5-5-0-1")
    assert [call[0] for call in calls] == ["station", "in station", "desktop", "in station",
                                           "close station"]


def test_a_desktop_that_already_existed_is_refused(monkeypatch):
    """CreateDesktopW opens a desktop that already exists under the name, and
    that desktop keeps its own DACL (measured: it returns a handle and sets no
    error). So a desktop whose DACL does not read back as the plan's is
    refused, before the station is narrowed or anything runs in it."""
    platform, calls = _private_station_fakes(monkeypatch, existing_desktop=True)
    plan = types.SimpleNamespace(desktop=desktop_plan(DesktopPolicy.PRIVATE_STATION, "r1"))
    with pytest.raises(OSError, match="not one this run made"):
        platform.open_desktop(Logon(object()), plan, "S-1-5-5-0-1")
    assert [call[0] for call in calls] == ["station", "in station", "desktop", "in station",
                                           "close desktop", "close station"]


@on_windows
def test_windows_an_existing_desktop_of_the_runs_name_is_refused():
    """The per-run desktop's name is made beforehand, with Windows's default
    DACL, in this process's own station; the run is then refused it."""
    from nornyx_forge import executor_windows_launch as module  # noqa: PLC0415

    platform = WindowsLaunchPlatform()
    w = platform._w
    logon_sid = module._creator_logon_sid(w)
    plan = types.SimpleNamespace(desktop=desktop_plan(
        DesktopPolicy.PER_RUN_DESKTOP_IN_INTERACTIVE_STATION, f"exists-{os.getpid()}"))
    existing = w.user32.CreateDesktopW(plan.desktop.desktop_name, None, None, 0,
                                       0x1FF | 0x000F0000, None)
    assert existing, w.error()
    try:
        with pytest.raises(OSError, match="not one this run made") as refused:
            platform.open_desktop(Logon(None), plan, logon_sid)
        assert str(refused.value) == DESKTOP_NOT_NEW
        fresh = desktop_plan(DesktopPolicy.PER_RUN_DESKTOP_IN_INTERACTIVE_STATION,
                             f"fresh-{os.getpid()}")
        made = platform.open_desktop(Logon(None), types.SimpleNamespace(desktop=fresh),
                                     logon_sid)
        platform.close_desktop(made)
    finally:
        w.user32.CloseDesktop(existing)


# --- the observer and the token's label, on every platform -----------------------

class _Listings:
    """A process lister that returns its listings in turn, then the last one
    again; a listing that is an exception is raised."""

    def __init__(self, *listings):
        self.listings = list(listings)
        self.calls = 0

    def __call__(self):
        listing = self.listings[min(self.calls, len(self.listings) - 1)]
        self.calls += 1
        if isinstance(listing, BaseException):
            raise listing
        return listing


def test_the_poller_keeps_each_observed_process_once_and_nothing_else():
    lister = _Listings(
        [(0, None, 0, "Idle"), (10, "S-1-5-21-1-1", 1, "a.exe"), (11, "S-1-5-18", 0, "s.exe"),
         (12, None, 0, "protected.exe")],
        [(10, "S-1-5-21-1-1", 1, "a.exe"), (13, "S-1-5-21-1-2", 2, "b.exe")])
    poller = ProcessPoller(lister, ("S-1-5-21-1-1", "S-1-5-21-1-2"), interval=0.01).start()
    while lister.calls < 3:
        time.sleep(0.01)
    observation = poller.stop()
    assert observation.complete and observation.polls == lister.calls
    assert [(p.pid, p.owner_sid, p.session_id, p.image) for p in observation.processes] == [
        (10, "S-1-5-21-1-1", 1, "a.exe"), (13, "S-1-5-21-1-2", 2, "b.exe")]
    assert observation.unattributed == ("12 protected.exe",)
    assert observation.sids == ("S-1-5-21-1-1", "S-1-5-21-1-2")


def test_a_failed_listing_is_recorded_and_the_polling_goes_on():
    lister = _Listings([], OSError(5, "Access is denied"), [(7, "S-1-5-21-1-1", 1, "late.exe")])
    poller = ProcessPoller(lister, ("S-1-5-21-1-1",), interval=0.01).start()
    while lister.calls < 4:
        time.sleep(0.01)
    observation = poller.stop()
    assert not observation.complete
    assert observation.errors == ("OSError: [Errno 5] Access is denied",)
    assert [p.pid for p in observation.processes] == [7]


def test_an_observer_that_cannot_list_never_starts():
    with pytest.raises(OSError, match="denied"):
        ProcessPoller(_Listings(OSError(5, "denied")), ("S-1-5-21-1-1",)).start()


def test_the_observer_refuses_a_creator_that_is_not_elevated(monkeypatch):
    monkeypatch.setattr(executor_windows_launch, "_creator_elevated", lambda w: False)
    platform = object.__new__(WindowsLaunchPlatform)
    platform._w = None
    with pytest.raises(OSError, match="elevated creator"):
        platform.start_observer(("S-1-5-21-1-1",))


@pytest.mark.parametrize("label, rid", [("S-1-16-8192", 0x2000), ("S-1-16-12288", 0x3000),
                                        ("S-1-16-0", 0)])
def test_the_integrity_rid_is_the_labels_last_part(label, rid):
    assert integrity_rid_of(label) == rid


@pytest.mark.parametrize("label", ["S-1-5-32-544", "S-1-16-", "S-1-16-12x"])
def test_a_label_that_is_not_a_mandatory_label_is_refused(label):
    with pytest.raises(OSError, match="not a mandatory label"):
        integrity_rid_of(label)


def test_the_platform_exists_only_on_windows():
    if WINDOWS:
        WindowsLaunchPlatform()
    else:
        with pytest.raises(OSError, match="Windows hosts only"):
            WindowsLaunchPlatform()


def test_the_stub_reports_names_and_never_a_value(monkeypatch):
    monkeypatch.setenv("PROVIDER_KEY", KEY)
    out = io.StringIO()
    with redirect_stdout(out):
        assert executor_stub.main(["PROVIDER_KEY", "ABSENT_NAME"]) == 0
    assert KEY not in out.getvalue()
    report = json.loads(out.getvalue())
    assert report["secrets"] == {"PROVIDER_KEY": {"set": True, "length": len(KEY)},
                                 "ABSENT_NAME": {"set": False, "length": 0}}
    assert "PROVIDER_KEY" in {n.upper() for n in report["environment"]}


def test_the_stub_imports_the_standard_library_alone():
    """It is run from its source text, where nothing of this package exists."""
    import ast  # noqa: PLC0415

    roots = set()
    for node in ast.walk(ast.parse(STUB_SOURCE)):
        if isinstance(node, ast.Import):
            roots |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            roots.add((node.module or "").split(".")[0])
    assert roots == {"__future__", "ctypes", "json", "os", "sys"}


def test_the_temporary_account_is_refused_off_a_hosted_runner(monkeypatch):
    monkeypatch.delenv("NORNYX_FORGE_TEMPORARY_ACCOUNT_TESTS", raising=False)
    assert refusal() is not None
    with pytest.raises(RuntimeError):
        with temporary_account():
            pass  # pragma: no cover - never reached


# --- Windows, as this process's own user -----------------------------------------

def _as_judged(facts: TokenFacts) -> TokenFacts:
    """`facts` with what the judgement refuses taken out: the interactive
    logon is made a batch logon, Administrators is dropped (a hosted runner's
    user has it enabled; a workstation's unelevated user has it deny-only),
    the integrity is held at Medium at most, and the elevation is reported
    off, of the default type, with no linked token."""
    dropped = {INTERACTIVE_LOGON_SID, ADMINISTRATORS_SID, BATCH_LOGON_SID}
    groups = (facts.groups - dropped) | {BATCH_LOGON_SID}
    attributes = tuple(sorted([(s, a) for s, a in facts.group_attributes if s not in dropped]
                              + [(BATCH_LOGON_SID, 0x7)]))
    return dataclasses.replace(facts, groups=groups, group_attributes=attributes,
                               elevated=False, integrity_rid=min(facts.integrity_rid, 0x2000),
                               elevation_type=1, linked_token=False)


def _own_token_facts(w) -> TokenFacts:
    token = w.HANDLE()
    assert w.advapi.OpenProcessToken(w.kernel.GetCurrentProcess(), 0x0008,
                                     w.ctypes.byref(token))
    try:
        return token_facts_of(token)
    finally:
        w.kernel.CloseHandle(token)


class OwnUser(WindowsLaunchPlatform):
    """The real platform with the logon, the token and the profile stood in
    for: the process starts as this process's own user, by CreateProcessW.

    The token is not what these tests judge. The process starts with this
    process's own token whatever the facts say, and the judgement is tested
    in tests/test_executor_launch.py and, on a real batch token, by the
    temporary-account test below. So the facts are this process's own token,
    read for real, and the suspended process's own token, read for real
    through its handle, each with what the judgement refuses taken out
    (`_as_judged`). The observer lists processes for real, without asking
    for an elevated creator: this process's own are attributed either way."""

    def logon(self, account, password):
        return Logon(None)

    def token_facts(self, logon):
        return _as_judged(_own_token_facts(self._w))

    def process_token_facts(self, process):
        return _as_judged(super().process_token_facts(process))

    def start_observer(self, sids):
        return ProcessPoller(self._list_processes, sids).start()

    def load_profile(self, logon, account):
        return None

    def unload_profile(self, logon, profile):
        pass

    def delete_profile(self, user_sid):
        pass

    def close_logon(self, logon):
        pass

    def create_suspended(self, logon, plan, desktop, environment_block):
        return self._create(None, plan, desktop, environment_block)


def _own_sid() -> str:
    return OwnUser().token_facts(None).user_sid


def _alive(pid: int) -> bool:
    import ctypes  # noqa: PLC0415

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.restype = ctypes.c_void_p
    handle = kernel.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
    if not handle:
        return False
    try:
        return kernel.WaitForSingleObject(ctypes.c_void_p(handle), 0) != 0
    finally:
        kernel.CloseHandle(ctypes.c_void_p(handle))


def _run_own(tmp_path, policy="null", run_id="own", added=ADDED_NAMES, **kwargs):
    contract = _contract(_own_sid(), tmp_path, policy, added)
    plan = _plan(contract, tmp_path, run_id, added=added, **kwargs)
    return launch(plan, account="unused", password=Secret("unused"), platform=OwnUser())


def _own_station() -> str | None:
    """The name of this process's own window station."""
    w = WindowsLaunchPlatform()._w
    ctypes = w.ctypes
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.GetUserObjectInformationW.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                                 w.DWORD, ctypes.POINTER(w.DWORD)]
    name, needed = ctypes.create_unicode_buffer(256), w.DWORD()
    if not user32.GetUserObjectInformationW(w.user32.GetProcessWindowStation(), 2, name,
                                            ctypes.sizeof(name), ctypes.byref(needed)):
        return None
    return name.value


def _must_start(policy: str) -> bool:
    """Whether this context must be able to start the process under `policy`.

    Measured, not assumed. The null policy inherits a desktop this process
    already uses. A desktop in the interactive station is required where this
    process is itself in that station. A private station is made unnamed,
    and Windows names it after the logon session it is made in. As this
    process's own user that is this process's session, whose station of that
    name another process may already hold (measured on a workstation); the
    create-only flag then refuses it rather than share it. So the private
    station must start or be refused, at the desktop step alone, as already
    existing. (A hosted runner's did start.)"""
    if policy == "null":
        return True
    if policy == "per_run_desktop_in_interactive_station":
        return _own_station() == INTERACTIVE_STATION
    return False


@on_windows
@pytest.mark.parametrize("policy", POLICIES)
def test_windows_the_stub_starts_in_its_job_under_each_desktop_policy(tmp_path, policy,
                                                                     record_property):
    record = _run_own(tmp_path, policy, run_id=f"own-{POLICIES.index(policy)}")
    document = json.dumps(record.as_document())
    record_property("launch_cell", document)
    assert KEY not in document
    assert record.teardown_complete, document
    if not _must_start(policy) and record.outcome is Outcome.FAILED:
        # Refused where the run's desktop is made, and nothing else held.
        assert [s.name for s in record.steps if not s.ok] == ["open_desktop"], document
        assert "WinError 183" in next(s.error for s in record.steps if not s.ok), document
        assert "create_suspended" not in [s.name for s in record.steps], document
        return
    assert record.outcome is Outcome.EXITED and record.exit_code == 0, document
    report = json.loads(record.stdout)
    names = {n.upper() for n in report["environment"]}
    # Exactly the contract's names, and nothing of this process's environment.
    assert names == {"PATH", "PROGRAMDATA", "SYSTEMROOT", "TEMP", "TMP", "USERPROFILE",
                     "PROVIDER_KEY", "SYSTEMDRIVE"}, report["environment"]
    assert report["secrets"]["PROVIDER_KEY"] == {"set": True, "length": len(KEY)}
    assert report["user32"] == "loaded" and report["ole32"] == "initialised", report
    assert report["program_data"].lower().endswith("programdata"), report
    if policy == "per_run_desktop_in_interactive_station":
        assert (report["station"], report["desktop"]) == (INTERACTIVE_STATION,
                                                          "nornyx-run-own-2"), report
    if policy == "private_station":
        # Named by Windows after this process's logon session, and not the
        # station this process is in.
        station = report["station"]
        assert station.startswith("Service-0x") and station.endswith("$"), report
        assert station != _own_station() and report["desktop"] == "Default", report
        # The station the run made is gone with its last handle.
        w = WindowsLaunchPlatform()._w
        assert not w.user32.OpenWindowStationW(station, False, 0x0002)


@on_windows
def test_windows_every_fact_of_a_token_is_read():
    facts = _own_token_facts(WindowsLaunchPlatform()._w)
    assert None not in (facts.integrity_rid, facts.group_attributes, facts.elevation_type,
                        facts.linked_token, facts.session_id)
    assert facts.session_id == _process_session(os.getpid())
    assert facts.elevation_type in (1, 2, 3)
    assert facts.linked_token is (facts.elevation_type != 1)
    assert facts.groups == {s for s, a in facts.group_attributes if a & 0x4}


@on_windows
def test_windows_the_suspended_process_token_is_read_and_the_observer_sees_the_run(tmp_path):
    script = "import os, time; print(os.getpid(), flush=True); time.sleep(1)"
    record = _run_own(tmp_path, script=script)
    document = json.dumps(record.as_document())
    assert record.outcome is Outcome.EXITED and record.exit_code == 0, document
    own = _own_sid()
    assert record.process_token.user_sid == own
    assert record.process_token.logon_sid == record.token.logon_sid
    observation = record.observation
    assert observation.complete and own in observation.sids, document
    pid = int(record.stdout.split()[0])
    assert any(p.pid == pid and p.owner_sid == own for p in observation.processes), document


@on_windows
def test_windows_program_data_does_not_resolve_without_systemdrive(tmp_path):
    """Environment sufficiency, measured: with the contract's other names and
    not SystemDrive, the ProgramData known folder is not found, though
    ProgramData itself is set."""
    record = _run_own(tmp_path, added=("PROVIDER_KEY",))
    assert record.outcome is Outcome.EXITED and record.exit_code == 0
    report = json.loads(record.stdout)
    assert "SYSTEMDRIVE" not in {n.upper() for n in report["environment"]}
    assert "PROGRAMDATA" in {n.upper() for n in report["environment"]}
    assert report["program_data"] == "HRESULT 0x80070003", report


@on_windows
def test_windows_a_run_past_its_timeout_is_ended_with_its_job(tmp_path):
    script = "import os, time; print(os.getpid(), flush=True); time.sleep(120)"
    started = time.monotonic()
    record = _run_own(tmp_path, script=script, timeout=2)
    assert record.outcome is Outcome.TIMED_OUT and record.exit_code is None
    assert time.monotonic() - started < 60
    assert record.teardown_complete
    assert not _alive(int(record.stdout.split()[0]))


@on_windows
def test_windows_the_job_ends_a_descendant_the_process_left_running(tmp_path):
    script = ("import subprocess, sys; "
              "child = subprocess.Popen([sys.executable, '-I', '-S', '-c', "
              "'import time; time.sleep(120)']); print(child.pid, flush=True)")
    record = _run_own(tmp_path, script=script)
    assert record.outcome is Outcome.EXITED and record.exit_code == 0, record.as_document()
    child = int(record.stdout.split()[0])
    assert not _alive(child)


@on_windows
def test_windows_output_holding_the_key_is_withheld(tmp_path):
    script = "import os; print(os.environ['PROVIDER_KEY'])"
    record = _run_own(tmp_path, script=script)
    assert record.outcome is Outcome.EXITED
    assert record.disclosed == ("PROVIDER_KEY",) and record.stdout is None
    assert KEY not in json.dumps(record.as_document())


@on_windows
def test_windows_a_process_that_exits_with_still_actives_value_has_exited(tmp_path):
    """259 is STILL_ACTIVE's value, and a process may exit with it. The run
    has still exited, and its teardown neither ends it again nor fails."""
    record = _run_own(tmp_path, script="import sys; sys.exit(259)")
    assert record.outcome is Outcome.EXITED and record.exit_code == 259, record.as_document()
    assert record.teardown_complete, record.as_document()
    assert all(s.ok for s in record.steps), record.as_document()


@on_windows
def test_windows_the_job_listing_grows_and_a_failed_listing_still_ends_the_job(monkeypatch):
    """A job's process list is read into a buffer that grows until it holds
    every process: here from one slot to three processes. And a listing that
    fails does not stop the job being ended: its processes still exit, and
    the failure is raised after."""
    platform = WindowsLaunchPlatform()
    w = platform._w
    sleeper = [_interpreter(), "-I", "-S", "-c", "import time; time.sleep(120)"]
    started, jobs = [], []
    try:
        for listing in ("grows", "fails"):
            job = platform.create_job(0x2000)  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            jobs.append(job)
            batch = [subprocess.Popen(sleeper) for _ in range(3)]
            started += batch
            for child in batch:
                assert w.kernel.AssignProcessToJobObject(job, int(child._handle))
            if listing == "grows":
                members = platform._members(job, capacity=1)
                try:
                    assert len(members) == 3
                finally:
                    for member in members:
                        w.kernel.CloseHandle(member)
                platform.end_job(job)
            else:
                def unlistable(job, capacity=1024):
                    raise OSError("listing refused")
                monkeypatch.setattr(platform, "_members", unlistable)
                with pytest.raises(OSError, match="was ended and counts no process.*"
                                                  "listing refused"):
                    platform.end_job(job)
            assert [child.wait(timeout=10) for child in batch] == [1, 1, 1]
    finally:
        for child in started:
            if child.poll() is None:
                child.kill()
        for job in jobs:
            platform.close_job(job)


# --- Windows, as a temporary local account ---------------------------------------

def _grant(path: Path, sid: str) -> None:
    subprocess.run(["icacls", str(path), "/grant", f"*{sid}:(OI)(CI)F"], check=True,
                   capture_output=True)


def _process_session(pid: int) -> int | None:
    """The Windows session a process runs in, or None if it cannot be read."""
    import ctypes  # noqa: PLC0415 - Windows only
    from ctypes import wintypes  # noqa: PLC0415

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.ProcessIdToSessionId.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    session = wintypes.DWORD()
    if not kernel.ProcessIdToSessionId(pid, ctypes.byref(session)):
        return None
    return session.value


class _Recorded(WindowsLaunchPlatform):
    """The real platform, keeping the logon session id of each logon it
    makes, so a logon session left behind can be told apart from the run's;
    and the Windows session of the logon's token and of the process started,
    because a station or desktop is named within one session."""

    def __init__(self):
        super().__init__()
        self.logon_ids: list[str] = []
        self.sessions: dict[str, int | None] = {}

    def logon(self, account, password):
        made = super().logon(account, password)
        statistics = _token_bytes(self._w, made.token, 10)  # TokenStatistics
        luid = self._w.LUID.from_buffer_copy(statistics, 8)  # its AuthenticationId
        self.logon_ids.append(f"{luid.HighPart & 0xFFFFFFFF:08x}:{luid.LowPart:08x}")
        session = _token_bytes(self._w, made.token, 12)  # TokenSessionId
        self.sessions["token"] = self._w.DWORD.from_buffer_copy(session).value
        return made

    def create_suspended(self, logon, plan, desktop, environment_block):
        made = super().create_suspended(logon, plan, desktop, environment_block)
        self.sessions["process"] = _process_session(made.pid)
        return made


def _account_sessions(host, sid: str) -> list[dict]:
    """Each logon session the account still has: its id, logon type and
    authentication package. Read only to say what was left behind."""
    w = host._w
    count, luids = w.ULONG(), w.c_void_p()
    if w.secur.LsaEnumerateLogonSessions(w.ctypes.byref(count), w.ctypes.byref(luids)):
        return [{"unreadable": True}]
    found = []
    try:
        listed = w.ctypes.cast(luids, w.ctypes.POINTER(w.LUID))
        for i in range(count.value):
            data = w.c_void_p()
            if w.secur.LsaGetLogonSessionData(w.ctypes.byref(listed[i]), w.ctypes.byref(data)):
                continue
            try:
                session = w.ctypes.cast(data,
                                        w.ctypes.POINTER(w.SECURITY_LOGON_SESSION_DATA))[0]
                if session.Sid and host._sid_string(session.Sid) == sid:
                    found.append({
                        "logon_id": f"{session.LogonId.HighPart & 0xFFFFFFFF:08x}:"
                                    f"{session.LogonId.LowPart:08x}",
                        "logon_type": session.LogonType,
                        "package": host._text(session.AuthenticationPackage)})
            finally:
                w.secur.LsaFreeReturnBuffer(data)
    finally:
        w.secur.LsaFreeReturnBuffer(luids)
    return found


def _tail(output: bytes | None, keep: int = 2000) -> str | None:
    return None if output is None else output.decode("utf-8", "replace")[-keep:]


def _gone(read, timeout: float = 15.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not read():
            return True
        time.sleep(0.5)
    return not read()


@pytest.mark.skipif(refusal() is not None, reason=refusal() or "")
def test_windows_a_batch_logon_starts_the_stub_and_leaves_nothing(tmp_path, record_property):
    """Every desktop policy, as a temporary account with the batch right only.
    Each cell's outcome is recorded; every cell must tear down completely,
    leave no process or profile of the account, and its own logon session
    must end; and at least one cell must start the stub and see the
    account's batch token.

    The account's first logon is made before the cells, through the same
    platform, and whether its session outlives it is recorded, not asserted:
    measured on a hosted runner, the session of an account's first logon
    stayed listed for the rest of the test whatever that logon did, while
    every later logon's session ended with its teardown.

    Recorded, not asserted, beside the cells: the Windows session of each
    cell's token and process, and of this process (a station or desktop is
    named within one session); and a sweep of the private station under
    wider station grants than the plan's. Measured on a hosted runner: as
    the temporary account, in the creator's own session, the stub failed
    to initialise user32 (through `import _ctypes`) in a private station
    granting 0x37f, and ran in one granting READ_CONTROL as well; the plan
    now grants that. The sweep keeps the plan's grant without READ_CONTROL,
    so the reason for it stays measured. Each sweep cell must still tear
    down completely."""
    from nornyx_forge.executor_observer import windows_host  # noqa: PLC0415

    cells = {}
    with temporary_account() as account:
        first = _Recorded()
        logon = first.logon(account.name, Secret(account.password))
        try:
            first.unload_profile(logon, first.load_profile(logon, account.name))
        finally:
            first.close_logon(logon)
        first.delete_profile(account.sid)
        with windows_host() as host:
            def first_listed():
                return any(s.get("logon_id") in first.logon_ids
                           for s in _account_sessions(host, account.sid))
            first_logon = {"logon_ids": first.logon_ids,
                           "session_outlived_it": not _gone(first_listed)}
        def run_cell(n, policy, station_access=None):
            run_dir = tmp_path / f"cell{n}"
            run_dir.mkdir()
            _grant(run_dir, account.sid)
            plan = _plan(_contract(account.sid, run_dir, policy), run_dir, f"acct-{n}")
            if station_access is not None:
                plan = dataclasses.replace(plan, desktop=dataclasses.replace(
                    plan.desktop, station_access=station_access))
            platform = _Recorded()
            record = launch(plan, account=account.name, password=Secret(account.password),
                            platform=platform)
            document = record.as_document()
            text = json.dumps(document)
            assert KEY not in text and account.password not in text
            with windows_host() as host:
                def own_listed():
                    return any(s.get("logon_id") in platform.logon_ids
                               for s in _account_sessions(host, account.sid))
                leftovers = {
                    "process": not _gone(lambda: account.sid in host.processes().owners),
                    "logon_session": not _gone(own_listed),
                    "profile": not _gone(lambda: host.profile_present(account.sid)),
                }
                sessions_left = _account_sessions(host, account.sid)
            return {"outcome": document["outcome"],
                    "exit_code": record.exit_code,
                    "failed_step": next((s.as_document() for s in record.steps
                                         if not s.ok), None),
                    "problems": document["problems"],
                    "process_token": document["process_token"],
                    "observation": None if record.observation is None else {
                        "complete": record.observation.complete,
                        "polls": record.observation.polls,
                        "errors": list(record.observation.errors),
                        "account_seen": any(p.owner_sid == account.sid
                                            for p in record.observation.processes)},
                    "teardown_complete": record.teardown_complete,
                    "leftovers": leftovers,
                    "run_logon_ids": platform.logon_ids,
                    "sessions": platform.sessions,
                    "sessions_left": sessions_left,
                    "stub": json.loads(record.stdout) if record.exit_code == 0
                    and record.stdout else None,
                    # What a process that did not report said, so
                    # a failure names its cause. The launcher has
                    # already withheld output that holds a secret.
                    "stdout_tail": _tail(record.stdout) if record.exit_code else None,
                    "stderr_tail": _tail(record.stderr) if record.exit_code else None}

        for n, policy in enumerate(POLICIES):
            cells[policy] = run_cell(n, policy)
        # The plan's station grant without READ_CONTROL.
        sweep = {"private_station_0x37f": run_cell(len(POLICIES), "private_station",
                                                   station_access=0x037F)}
    matrix = json.dumps({"creator_station": _own_station(),
                         "creator_session": _process_session(os.getpid()),
                         "first_logon": first_logon, "cells": cells,
                         "station_grant_sweep": sweep}, indent=1, sort_keys=True)
    assert KEY not in matrix and account.password not in matrix
    record_property("launch_matrix", matrix)
    for cell in [*cells.values(), *sweep.values()]:
        assert cell["problems"] == [], matrix
        assert cell["teardown_complete"], matrix
        assert not any(cell["leftovers"].values()), matrix
    passed = [p for p, c in cells.items()
              if c["stub"] and c["stub"].get("token", {}).get("user") == account.sid
              and BATCH_LOGON_SID in c["stub"]["token"]["groups"]
              and not c["stub"]["token"]["elevated"]
              and c["process_token"]["user_sid"] == account.sid
              and c["observation"]["complete"]
              and c["stub"]["user32"] == "loaded" and c["stub"]["ole32"] == "initialised"]
    assert passed, matrix


@pytest.mark.skipif(refusal() is not None, reason=refusal() or "")
def test_windows_a_wrong_password_fails_at_the_logon_and_holds_nothing(tmp_path):
    with temporary_account() as account:
        plan = _plan(_contract(account.sid, tmp_path, "null"), tmp_path, "acct-bad")
        record = launch(plan, account=account.name, password=Secret("not-the-password-1A!"),
                        platform=WindowsLaunchPlatform())
    assert record.outcome is Outcome.FAILED
    assert [s.name for s in record.steps] == ["logon"]
    assert record.teardown == ()
