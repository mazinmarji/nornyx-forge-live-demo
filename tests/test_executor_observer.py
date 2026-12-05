"""The observer: every fact a contract names, read from a host.

Two halves. A scripted host drives `observe` on every platform: what is asked,
as which token, and how a read that fails becomes an unobserved fact. The
Windows tests read this host through `WindowsHost` and compare it with what
the operating system's own tools report and with ACLs the test writes on its
own temporary folders. They create no account and need no elevation: what an
unelevated token cannot read is asserted to be unobserved, and what only an
elevated one can is asserted where the token is elevated, as it is in the
windows-runtime CI job.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

import pytest
from executor_fixtures import (
    ADMIN,
    ADMINISTRATORS,
    ANCESTORS,
    API_SETS,
    FILES,
    IMAGES,
    READ_EXECUTE,
    RUNNER,
    SANDBOX_GROUP,
    SANDBOX_OFFLINE,
    SANDBOX_ONLINE,
    SERVICE,
    SYSTEM,
    USERS,
    contract,
    gate_only_document,
    passing_observation,
)
from pe_builder import build_image

from nornyx_forge import executor_observer
from nornyx_forge.executor_contract import ACCOUNT_ROLES, LOGON_RIGHT_OF, load_contract
from nornyx_forge.executor_observer import (
    BATCH,
    DIRECTORY,
    FILE,
    GROUP,
    INTERACTIVE,
    LOCAL,
    LOCAL_ACCOUNT,
    LOGON_SIDS,
    LOGON_TYPE_SID,
    NONE,
    NOT_WOW64,
    OTHER,
    REPARSE_POINT,
    USER,
    Examined,
    Processes,
    Subject,
    Unobservable,
    WindowsHost,
    _process_machine,
    observe,
    refuse_redirected,
    subject_of,
    windows_host,
)
from nornyx_forge.executor_preflight import evaluate
from nornyx_forge.pe_imports import AMD64

WINDOWS = sys.platform == "win32"
windows_only = pytest.mark.skipif(not WINDOWS, reason="Windows is the subject: these read "
                                  "this host through Authz, LSA, the account database, the "
                                  "service control manager and the registry")

READS = ("token_user", "session_kind", "token_elevated", "account_kind", "user_disabled",
         "groups", "account_rights", "processes", "logon_session_users", "profile_present",
         "examine", "service_present", "system_directory", "module", "api_set_implemented")


class ScriptedHost:
    """A host that answers as `passing_observation()` describes, and records.

    Like a real Windows host, it attributes no owner to one process of its
    own, so the logon sessions are read too."""

    def __init__(self, document: dict | None = None) -> None:
        self.contract = load_contract(document) if document else contract()
        self.facts = passing_observation()
        self.fail: dict[str, type[BaseException]] = {}
        self.fail_on: dict[str, str] = {}
        self.kinds = {ADMIN: USER, RUNNER: USER, SANDBOX_OFFLINE: USER, SANDBOX_ONLINE: USER,
                      SANDBOX_GROUP: GROUP}
        self.disabled: set[str] = set()
        self.rights = {sid: f.rights for sid, f in self.facts.principals.items()}
        self.owners = [ADMIN] * 7
        self.unattributed: tuple[str, ...] = ("236 Secure System",)
        self.sessions = {ADMIN, "S-1-5-18"}
        self.examined: dict[str, Examined] = {}
        self.images: dict[str, bytes] = dict(IMAGES)
        self.module_access: dict[str, int] = {}
        self.api_sets: set[str] = set(API_SETS)
        self.calls: list[tuple[str, object]] = []
        paths = {o.path: o.id for o in self.contract.objects}
        for path, oid in paths.items():
            f = self.facts.objects[oid]
            self.examined[path] = Examined(exists=bool(f.exists), kind=f.kind,
                                           sha256=f.sha256, access=dict(f.access))
        for path, masks in self.facts.ancestors.items():
            self.examined[path] = Examined(exists=True, kind=DIRECTORY, access=dict(masks))

    def _call(self, name: str, argument: object = None) -> None:
        self.calls.append((name, argument))
        if name in self.fail and self.fail_on.get(name, argument) == argument:
            raise self.fail[name](f"{name} could not be read")

    def token_user(self) -> str:
        self._call("token_user")
        return str(self.facts.launch.user_sid)

    def session_kind(self) -> str:
        self._call("session_kind")
        return str(self.facts.launch.session)

    def token_elevated(self) -> bool:
        self._call("token_elevated")
        return bool(self.facts.launch.elevated)

    def account_kind(self, sid: str) -> str:
        self._call("account_kind", sid)
        return self.kinds.get(sid, NONE)

    def user_disabled(self, sid: str) -> bool:
        self._call("user_disabled", sid)
        return sid in self.disabled

    def groups(self, subject: Subject) -> frozenset[str]:
        self._call("groups", subject)
        return frozenset(self.facts.principals[subject.sid].groups or ()) | set(subject.extra)

    def account_rights(self, sid: str) -> frozenset[str]:
        self._call("account_rights", sid)
        return frozenset(self.rights.get(sid, ()))

    def processes(self) -> Processes:
        self._call("processes")
        return Processes(tuple(self.owners), self.unattributed)

    def logon_session_users(self) -> frozenset[str]:
        self._call("logon_session_users")
        return frozenset(self.sessions)

    def profile_present(self, sid: str) -> bool:
        self._call("profile_present", sid)
        return False

    def examine(self, path: str, *, digest: bool, subjects: Sequence[Subject]) -> Examined:
        self._call("examine", path)
        self.calls.append(("examined_as", (path, digest, tuple(subjects))))
        return self.examined[path]

    def service_present(self, name: str) -> bool:
        self._call("service_present", name)
        return False

    def system_directory(self) -> str:
        self._call("system_directory")
        return SYSTEM

    def module(self, path: str, *, subjects: Sequence[Subject]) -> Examined:
        self._call("module", path)
        self.calls.append(("module_as", (path, tuple(subjects))))
        data = self.images.get(path.lower())
        if data is None:
            return Examined(exists=False)
        return Examined(exists=True, kind=FILE, content=data,
                        access={s.sid: self.module_access.get(path.lower(), READ_EXECUTE)
                                for s in subjects})

    def api_set_implemented(self, name: str) -> bool:
        self._call("api_set_implemented", name)
        return name.lower() in self.api_sets


def _codes(report: dict) -> set[str]:
    return {f["code"] for f in report["findings"]}


def _findings(host: ScriptedHost) -> list[tuple[str, str, str]]:
    report = evaluate(host.contract, observe(host.contract, host))
    return [(f["code"], f["subject"], f["detail"]) for f in report["findings"]]


# --- what is asked, on every platform ------------------------------------------

def test_a_host_that_holds_the_contract_is_observed_as_passing():
    host = ScriptedHost()
    report = evaluate(host.contract, observe(host.contract, host))
    assert report["verdict"] == "pass" and report["findings"] == []


def test_the_gate_only_executor_is_observed_as_passing_too():
    host = ScriptedHost(gate_only_document())
    report = evaluate(host.contract, observe(host.contract, host))
    assert report["verdict"] == "pass", report["findings"]


@pytest.mark.parametrize("read", READS)
def test_each_read_that_fails_refuses_as_not_observed(read):
    host = ScriptedHost()
    host.fail[read] = OSError
    findings = _findings(host)
    assert findings, f"{read} failing left the host passing"
    assert {code for code, _, _ in findings} == {"FACT_NOT_OBSERVED"}, findings


def test_an_incomplete_read_is_unobserved_like_a_failed_one():
    assert issubclass(Unobservable, OSError)
    host = ScriptedHost()
    host.fail["processes"] = Unobservable
    assert sorted(_findings(host)) == sorted(
        ("FACT_NOT_OBSERVED", f"principal {pid}", "the processes running under it was not "
         "observed") for pid in ("runner", "sandbox_offline", "sandbox_online"))


def test_a_defect_in_a_read_is_not_swallowed():
    host = ScriptedHost()
    host.fail["account_kind"] = ValueError
    with pytest.raises(ValueError):
        observe(host.contract, host)


def test_each_principal_is_read_as_the_token_its_role_logs_on_with():
    c = contract()
    subjects = {p.id: subject_of(p) for p in c.principals}
    assert subjects["admin"] == Subject(ADMIN, (LOCAL, LOCAL_ACCOUNT))
    assert subjects["runner"] == Subject(RUNNER, (LOCAL, LOCAL_ACCOUNT, BATCH))
    assert subjects["sandbox_offline"] == Subject(SANDBOX_OFFLINE,
                                                  (LOCAL, LOCAL_ACCOUNT, INTERACTIVE))
    assert subjects["sandbox_group"] == Subject(SANDBOX_GROUP, (), with_groups=False)
    host = ScriptedHost()
    observe(host.contract, host)
    asked = {arg for name, arg in host.calls if name == "groups"}
    assert asked == set(subjects.values())


def test_each_account_role_is_read_as_the_logon_type_its_contract_makes_it_hold():
    assert set(LOGON_RIGHT_OF) == set(ACCOUNT_ROLES)
    for role, right in LOGON_RIGHT_OF.items():
        assert LOGON_SIDS[role] == (LOCAL, LOCAL_ACCOUNT, LOGON_TYPE_SID[right]), role
    assert LOGON_TYPE_SID == {"SeBatchLogonRight": BATCH,
                              "SeInteractiveLogonRight": INTERACTIVE}


def test_objects_are_examined_as_their_rules_name_and_ancestors_as_every_other_principal():
    host = ScriptedHost()
    observe(host.contract, host)
    examined = {path: (digest, subjects) for name, (path, digest, subjects) in
                ((n, a) for n, a in host.calls if n == "examined_as")}
    c = host.contract
    others = tuple(subject_of(p) for p in c.others)
    for o in c.objects:
        digest, subjects = examined[o.path]
        if o.state.value == "run":
            assert (digest, subjects) == (False, ()), o.id
        else:
            assert digest is (o.kind.value == "file"), o.id
            assert subjects == tuple(subject_of(c.principal(r.principal)) for r in o.access)
    for path in ANCESTORS:
        assert examined[path] == (False, others)


@pytest.mark.parametrize("sid,kind", [(RUNNER, GROUP), (RUNNER, OTHER), (RUNNER, NONE),
                                      (SANDBOX_GROUP, USER), (SANDBOX_GROUP, NONE)])
def test_a_sid_that_is_not_the_kind_its_role_names_does_not_exist_as_that_principal(sid, kind):
    host = ScriptedHost()
    host.kinds[sid] = kind
    pid = {RUNNER: "runner", SANDBOX_GROUP: "sandbox_group"}[sid]
    assert ("PRINCIPAL_ABSENT", f"principal {pid}", "does not exist") in _findings(host)


def test_a_group_is_enabled_without_reading_user_flags_and_a_disabled_user_is_not():
    host = ScriptedHost()
    host.disabled.add(SANDBOX_ONLINE)
    findings = _findings(host)
    assert findings == [("PRINCIPAL_STATE", "principal sandbox_online",
                         "is disabled, and must be enabled")]
    assert ("user_disabled", SANDBOX_GROUP) not in host.calls


def test_logon_rights_are_held_through_any_group_and_privileges_are_not_rights():
    host = ScriptedHost()
    host.rights[USERS] = frozenset({"SeDenyBatchLogonRight", "SeDebugPrivilege"})
    host.rights[BATCH] = frozenset({"SeInteractiveLogonRight"})
    observation = observe(host.contract, host)
    assert observation.principals[RUNNER].rights == frozenset(
        {"SeBatchLogonRight", "SeDenyBatchLogonRight", "SeInteractiveLogonRight"})
    assert sorted(_findings(host)) == [
        ("RIGHT_FORBIDDEN", "principal runner", "holds SeDenyBatchLogonRight"),
        ("RIGHT_FORBIDDEN", "principal runner", "holds SeInteractiveLogonRight"),
    ]


def test_one_group_whose_rights_cannot_be_read_leaves_every_right_unobserved():
    host = ScriptedHost()
    host.fail["account_rights"] = OSError
    host.fail_on["account_rights"] = BATCH
    assert sorted(_findings(host)) == [
        ("FACT_NOT_OBSERVED", "principal runner", "its logon rights was not observed")]


def test_processes_are_counted_per_account_and_the_administrative_ones_are_not_leftovers():
    host = ScriptedHost()
    host.owners += [RUNNER, RUNNER, SANDBOX_OFFLINE]
    assert sorted(_findings(host)) == [
        ("LEFTOVER_PROCESS", "principal runner", "2 process(es) run under it"),
        ("LEFTOVER_PROCESS", "principal sandbox_offline", "1 process(es) run under it"),
    ]
    observation = observe(host.contract, host)
    assert observation.principals[ADMIN].processes is None
    assert observation.principals[SANDBOX_GROUP].processes is None


def test_with_an_unattributed_process_an_account_with_a_logon_session_is_unobserved():
    host = ScriptedHost()
    host.sessions.add(SANDBOX_ONLINE)
    assert _findings(host) == [("FACT_NOT_OBSERVED", "principal sandbox_online",
                                "the processes running under it was not observed")]
    host.owners.append(SANDBOX_ONLINE)
    assert _findings(host) == [("LEFTOVER_PROCESS", "principal sandbox_online",
                                "1 process(es) run under it")]


def test_logon_sessions_are_read_only_when_a_process_has_no_owner():
    host = ScriptedHost()
    host.unattributed = ()
    host.fail["logon_session_users"] = OSError
    assert _findings(host) == []
    assert ("logon_session_users", None) not in host.calls
    host.unattributed = ("280 Registry",)
    assert {code for code, _, _ in _findings(host)} == {"FACT_NOT_OBSERVED"}


def test_profiles_are_read_for_runner_and_sandbox_accounts_only():
    host = ScriptedHost()
    observe(host.contract, host)
    assert sorted(arg for name, arg in host.calls if name == "profile_present") == sorted(
        [RUNNER, SANDBOX_OFFLINE, SANDBOX_ONLINE])


@pytest.mark.parametrize("seen", [Examined(exists=True, kind=REPARSE_POINT, access={}),
                                  Examined(exists=True, kind=FILE, access={}),
                                  Examined(exists=False)],
                         ids=["reparse_point", "file", "absent"])
def test_an_ancestor_that_is_not_a_plain_directory_is_unobserved(seen):
    host = ScriptedHost()
    masks = dict(host.examined["C:\\zf\\seeds"].access)
    host.examined["C:\\zf\\seeds"] = replace(seen, access=masks if seen.exists else {})
    assert sorted(_findings(host)) == sorted(
        ("FACT_NOT_OBSERVED", "ancestor C:\\zf\\seeds", f"the effective access of {pid} was "
         "not observed") for pid in ("runner", "sandbox_group", "sandbox_offline",
                                     "sandbox_online"))


def test_an_object_that_is_a_reparse_point_is_the_wrong_kind():
    host = ScriptedHost()
    host.examined["C:\\zf\\tools"] = replace(host.examined["C:\\zf\\tools"],
                                             kind=REPARSE_POINT)
    # It is also above the probe, so as an ancestor it names nothing read.
    assert sorted(_findings(host)) == sorted([
        ("OBJECT_KIND", "object tools", "is a reparse_point, not a directory"),
        *(("FACT_NOT_OBSERVED", "ancestor C:\\zf\\tools",
           f"the effective access of {pid} was not observed")
          for pid in ("runner", "sandbox_offline", "sandbox_online", "sandbox_group"))])


def test_a_mask_the_host_did_not_return_is_unobserved():
    host = ScriptedHost()
    seen = host.examined["C:\\zf\\gate\\run-act.ps1"]
    host.examined["C:\\zf\\gate\\run-act.ps1"] = replace(
        seen, access={sid: m for sid, m in seen.access.items() if sid != SANDBOX_ONLINE})
    assert _findings(host) == [("FACT_NOT_OBSERVED", "object gate",
                                "the effective access of sandbox_online was not observed")]


def test_a_named_service_that_is_present_refuses():
    host = ScriptedHost()
    host.service_present = lambda name: name == SERVICE  # type: ignore[method-assign]
    assert _findings(host) == [("SERVICE_PRESENT", f"service {SERVICE}",
                                "is present and must be absent")]


def test_the_windows_reader_is_this_hosts_only_where_this_host_is_windows():
    if WINDOWS:
        with windows_host() as host:
            assert isinstance(host, WindowsHost)
    else:
        with pytest.raises(Unobservable):
            windows_host()


# --- the loading closure, on every platform ------------------------------------

CODEX, HELPER = "C:\\zf\\codex\\codex.exe", "C:\\zf\\codex\\helper.dll"
SYNCH = "api-ms-win-core-synch-l1-2-0.dll"


def _loading(host: ScriptedHost) -> list[tuple[str, str, str]]:
    return [f for f in _findings(host) if f[1].startswith(("image ", "loading "))]


def test_the_observer_reads_exactly_the_paths_the_preflight_looks_at():
    host = ScriptedHost()
    observation = observe(host.contract, host)
    read = {str(argument).lower() for name, argument in host.calls if name == "module"}
    assert read == set(observation.files) == set(passing_observation().files)


def test_each_path_is_read_once_as_every_account_that_opens_an_image():
    host = ScriptedHost()
    observe(host.contract, host)
    reads = [argument for name, argument in host.calls if name == "module_as"]
    paths = [path.lower() for path, _ in reads]
    assert len(paths) == len(set(paths))
    openers = tuple(subject_of(host.contract.principal(pid))
                    for pid in ("runner", "sandbox_offline", "sandbox_online"))
    assert all(subjects == openers for _, subjects in reads)
    assert BATCH in openers[0].extra and INTERACTIVE in openers[1].extra


def test_the_digest_and_the_tables_are_taken_from_the_same_bytes():
    host = ScriptedHost()
    other = build_image(["helper.dll", "KERNEL32.dll", "gone.dll"])
    host.images[CODEX.lower()] = other
    m = observe(host.contract, host).module(CODEX)
    assert m.sha256 == hashlib.sha256(other).hexdigest()
    assert m.static == ("helper.dll", "KERNEL32.dll", "gone.dll") and m.delayed == ()
    assert sorted(_loading(host)) == sorted([
        ("MODULE_DIGEST", "image provider as runner",
         f"the tables of {CODEX} were read from bytes the contract does not name"),
        ("MODULE_UNRESOLVED", "image provider as runner",
         f"gone.dll, which {CODEX} imports, is in none of C:\\zf\\codex, {SYSTEM}, where its "
         "application search is sure to look")])


def test_bytes_that_are_not_an_image_are_read_as_no_image():
    host = ScriptedHost()
    host.images[HELPER.lower()] = b"MZ and nothing more"
    m = observe(host.contract, host).module(HELPER)
    assert (m.exists, m.kind, m.image, m.static) == (True, FILE, False, None)
    assert sorted(code for code, _, _ in _loading(host)) == ["MODULE_DIGEST",
                                                             "MODULE_NOT_IMAGE"]


def test_a_module_read_that_fails_leaves_that_path_alone_unobserved():
    host = ScriptedHost()
    host.fail["module"], host.fail_on["module"] = OSError, HELPER
    assert _loading(host) == [("FACT_NOT_OBSERVED", "image provider as runner",
                               f"whether {HELPER} exists was not observed")]


def test_a_module_returned_without_its_content_is_not_read_as_an_image():
    host = ScriptedHost()
    whole = host.module

    def module(path, *, subjects):
        seen = whole(path, subjects=subjects)
        return replace(seen, content=None) if path.lower() == HELPER.lower() else seen

    host.module = module
    m = observe(host.contract, host).module(HELPER)
    assert (m.exists, m.kind, m.sha256, m.image) == (True, FILE, None, None)
    assert {code for code, _, _ in _loading(host)} == {"FACT_NOT_OBSERVED"}


def test_without_a_system_directory_no_module_is_read():
    host = ScriptedHost()
    host.fail["system_directory"] = OSError
    observation = observe(host.contract, host)
    assert observation.files == {} and not [c for c in host.calls if c[0] == "module"]
    assert _loading(host) == [("FACT_NOT_OBSERVED", "loading closure",
                               "the system directory was not observed")]


def test_each_api_set_the_closure_imports_is_asked_once_and_recorded():
    host = ScriptedHost()
    observation = observe(host.contract, host)
    asked = [argument for name, argument in host.calls if name == "api_set_implemented"]
    assert asked == [SYNCH]
    assert observation.api_sets == passing_observation().api_sets == {SYNCH: True}


def test_an_api_set_this_host_lacks_is_read_as_such():
    host = ScriptedHost()
    host.api_sets.clear()
    assert observe(host.contract, host).api_set(SYNCH) is False
    assert _loading(host) == [("MODULE_UNRESOLVED", "image provider as runner",
                               f"{SYNCH}, which {CODEX} imports, is an API set this host "
                               "does not implement")]


def test_a_module_an_opener_cannot_read_is_read_as_such():
    host = ScriptedHost()
    host.module_access[HELPER.lower()] = 0x0080
    assert _loading(host) == [("MODULE_ACCESS", "image provider as runner",
                               f"runner cannot read and execute {HELPER}")]


# --- under WOW64, no read at all -------------------------------------------------

@pytest.mark.parametrize("machine", [0x014C, 0x01C4, None])
def test_an_observer_whose_system_reads_are_redirected_is_refused(machine):
    """x86 and 32-bit ARM under WOW64, and an answer that could not be read."""
    with pytest.raises(Unobservable, match="WOW64"):
        refuse_redirected(machine)
    refuse_redirected(NOT_WOW64)


def test_a_windows_host_under_wow64_refuses_before_its_first_read(monkeypatch):
    """The refusal is in the constructor, so no reader exists to read with."""
    asked = []
    monkeypatch.setattr(executor_observer, "_windows_api", lambda: object())
    monkeypatch.setattr(executor_observer, "_process_machine",
                        lambda w: asked.append(w) or 0x014C)
    with pytest.raises(Unobservable, match="redirected to the 32-bit one"):
        WindowsHost()
    assert len(asked) == 1


# --- this host, on Windows ------------------------------------------------------

def _powershell(script: str) -> str:
    done = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                           script], capture_output=True, text=True, timeout=120, check=True)
    return done.stdout


def _icacls(path: Path, *arguments: str) -> None:
    subprocess.run(["icacls", str(path), *arguments], capture_output=True, text=True,
                   timeout=60, check=True)


def _local_users() -> dict[str, bool]:
    out = _powershell("Get-LocalUser | ForEach-Object { \"$($_.SID.Value) $($_.Enabled)\" }")
    return {sid: enabled == "True" for sid, enabled in
            (line.split() for line in out.splitlines() if line.strip())}


def _local_groups() -> list[str]:
    out = _powershell("Get-LocalGroup | ForEach-Object { $_.SID.Value }")
    return [sid for sid in out.split() if sid.startswith("S-1-5-21-")]


def _guest() -> str:
    return next(sid for sid in _local_users() if sid.endswith("-501"))


def _private(path: Path, me: str) -> None:
    """Only this user, Administrators and SYSTEM, inheriting nothing."""
    _icacls(path, "/inheritance:r", "/grant:r", f"*{me}:(OI)(CI)F",
            f"*{ADMINISTRATORS}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F")


GUESTS = "S-1-5-32-546"
WRITE, DELETE, DELETE_CHILD = 0x116, 0x10000, 0x40


@windows_only
def test_windows_this_process_is_read_from_its_own_token():
    with windows_host() as host:
        # This interpreter is native, so the host it reads is the one a
        # 64-bit process loads from.
        assert _process_machine(host._w) == NOT_WOW64
        me = host.token_user()
        assert me == _powershell(
            "[Security.Principal.WindowsIdentity]::GetCurrent().User.Value").strip()
        assert isinstance(host.token_elevated(), bool)
        session = host.session_kind()
        expected = int(_powershell("(Get-Process -Id $PID).SessionId").strip())
        assert (session == "service") is (expected == 0)
        assert session in ("service", "console", "remote")


@windows_only
def test_windows_accounts_are_read_by_kind_state_and_group():
    users = _local_users()
    with windows_host() as host:
        me = host.token_user()
        domain = host.account_domain()
        assert me.rpartition("-")[0] == domain, "this job runs as a local account"
        for sid, enabled in users.items():
            assert host.account_kind(sid) == USER, sid
            assert host.user_disabled(sid) is (not enabled), sid
        for sid in _local_groups():
            assert host.account_kind(sid) == GROUP, sid
        assert host.account_kind(f"{domain}-{secrets.randbelow(10**6) + 10**8}") == NONE
        # Outside this machine's account domain nothing is a local principal:
        # a built-in or well-known group, or another domain's account with
        # this account's own RID, whose namesake here must not be read.
        foreign = "S-1-5-21-1-2-3-" + me.rpartition("-")[2]
        for sid in (ADMINISTRATORS, "S-1-1-0", foreign):
            assert host.account_kind(sid) == OTHER, sid
        with pytest.raises(Unobservable):
            host.user_disabled(foreign)
        groups = host.groups(Subject(me, (LOCAL, LOCAL_ACCOUNT, BATCH)))
        assert {USERS, "S-1-1-0", "S-1-5-11", LOCAL, LOCAL_ACCOUNT, BATCH} <= groups
        guest = _guest()
        assert GUESTS in host.groups(Subject(guest))
        assert host.groups(Subject(GUESTS, (BATCH,), with_groups=False)) == {BATCH}


@windows_only
def test_windows_effective_access_follows_the_acl_the_groups_and_the_logon_sids(tmp_path):
    with windows_host() as host:
        me, guest = host.token_user(), _guest()
        _private(tmp_path, me)
        files = {}
        for name, grants in {"read": [f"*{GUESTS}:(RX)"],
                             "modify": [f"*{GUESTS}:(M)"],
                             "batch": [f"*{BATCH}:(M)"]}.items():
            files[name] = tmp_path / f"{name}.txt"
            files[name].write_bytes(b"x")
            _icacls(files[name], "/grant", *grants)
        _icacls(files["modify"], "/deny", f"*{guest}:(W)")
        child = tmp_path / "parent"
        child.mkdir()
        _icacls(child, "/grant", f"*{GUESTS}:(DC)")
        group, user = Subject(GUESTS, (), with_groups=False), Subject(guest)
        batch_user = Subject(guest, (BATCH,))

        def masks(path: Path, *subjects: Subject) -> dict[str, int | None]:
            return dict(host.examine(str(path), digest=False, subjects=subjects).access)

        read = masks(files["read"], group, user)
        assert read[GUESTS] & READ_EXECUTE == READ_EXECUTE and not read[GUESTS] & WRITE
        assert read[guest] & READ_EXECUTE == READ_EXECUTE, "a member holds its group's access"
        modify = masks(files["modify"], group, user)
        assert modify[GUESTS] & WRITE == WRITE and modify[GUESTS] & DELETE
        assert not modify[guest] & WRITE, "a deny on the member outranks its group's grant"
        assert not masks(files["batch"], user)[guest] & WRITE
        assert masks(files["batch"], batch_user)[guest] & WRITE == WRITE
        assert masks(child, group)[GUESTS] & DELETE_CHILD
        assert not masks(tmp_path, group)[GUESTS] & DELETE_CHILD


@windows_only
def test_windows_an_object_is_opened_as_itself_and_hashed_while_no_one_can_write_it(tmp_path):
    body = secrets.token_bytes(3 << 20)
    target = tmp_path / "payload.bin"
    target.write_bytes(body)
    link = tmp_path / "link"
    subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(tmp_path)],
                   capture_output=True, check=True, timeout=60)
    with windows_host() as host:
        seen = host.examine(str(target), digest=True, subjects=())
        assert (seen.exists, seen.kind, seen.sha256) == (True, FILE,
                                                         hashlib.sha256(body).hexdigest())
        assert host.examine(str(tmp_path), digest=False, subjects=()).kind == DIRECTORY
        assert host.examine(str(link), digest=False, subjects=()).kind == REPARSE_POINT
        assert host.examine(str(tmp_path / "absent"), digest=False, subjects=()) == Examined(
            exists=False)
        with open(target, "r+b"):
            with pytest.raises(OSError):
                host.examine(str(target), digest=True, subjects=())


@windows_only
def test_windows_rights_processes_sessions_profiles_and_services_are_read_or_unobserved():
    with windows_host() as host:
        me, elevated = host.token_user(), host.token_elevated()
        if elevated:
            assert "SeInteractiveLogonRight" in host.account_rights(ADMINISTRATORS)
            assert host.account_rights("S-1-5-21-1-2-3-4999") == frozenset()
            processes = host.processes()
            assert processes.owners.count(me) >= 1
            assert "S-1-5-21-1-2-3-4999" not in processes.owners
            sessions = host.logon_session_users()
            assert me in sessions and "S-1-5-21-1-2-3-4999" not in sessions
        else:
            with pytest.raises(OSError):
                host.account_rights(ADMINISTRATORS)
            with pytest.raises(Unobservable):
                host.processes()
            with pytest.raises(Unobservable):
                host.logon_session_users()
        # A logon session that records no SID is attributed by its name.
        assert host._sid_of_name("NT AUTHORITY\\SYSTEM") == "S-1-5-18"
        assert host._sid_of_name(f"NoSuchAccount{secrets.token_hex(6)}") is None
        assert host.profile_present(me) is True
        assert host.profile_present("S-1-5-21-1-2-3-4999") is False
        assert host.service_present("EventLog") is True
        assert host.service_present(f"NoSuchService{secrets.token_hex(6)}") is False


@windows_only
def test_windows_a_contract_is_observed_end_to_end(tmp_path):
    root = tmp_path / "zone"
    (root / "gate").mkdir(parents=True)
    (root / "tools").mkdir()
    (root / "codex").mkdir()
    (root / "seeds").mkdir()
    gate, provider, seed = root / "gate" / "run-act.ps1", root / "codex" / "codex.exe", \
        root / "seeds" / "config.toml"
    helper, probe = root / "codex" / "helper.dll", root / "tools" / "probe.exe"
    # The images are synthetic, and import modules every Windows system holds.
    for path, body in ((gate, b"gate"), (seed, b"seed"),
                       (provider, IMAGES["c:\\zf\\codex\\codex.exe"]),
                       (helper, IMAGES["c:\\zf\\codex\\helper.dll"]),
                       (probe, IMAGES["c:\\zf\\tools\\probe.exe"])):
        path.write_bytes(body)
    with windows_host() as host:
        me, guest = host.token_user(), _guest()
    _private(root, me)
    _icacls(root / "codex", "/grant", f"*{guest}:(OI)(CI)(RX)")
    _icacls(root / "tools", "/grant", f"*{guest}:(OI)(CI)(RX)")
    document = gate_only_document()
    document["principals"][0]["sid"] = me
    document["principals"][1]["sid"] = guest
    paths = {"forge_zone": root, "gate": gate, "tools": root / "tools", "provider": provider,
             "provider_helper": helper, "probe": probe, "seed_config": seed,
             "run_home": tmp_path / "run" / "home"}
    for obj in document["objects"]:
        obj["path"] = str(paths[obj["id"]])
        if obj["sha256"] is not None:
            obj["sha256"] = hashlib.sha256(Path(obj["path"]).read_bytes()).hexdigest()
    c = load_contract(document)
    with windows_host() as host:
        observation = observe(c, host)
        # The query is asked by the set's contract name, whichever spelling an
        # import table uses; what the loader itself says of each spelling is
        # kept for the message, since one build answered False for ".dll".
        raw = {spelling: bool(host._w.apiquery.IsApiSetImplemented(spelling))
               for spelling in (b"api-ms-win-core-synch-l1-2-0",
                                b"api-ms-win-core-synch-l1-2-0.dll")}
        for spelling in (SYNCH, SYNCH[:-4], SYNCH.upper()):
            assert host.api_set_implemented(spelling) is True, (spelling, raw)
        # This host's loader answers for an API set it does not implement too.
        assert host.api_set_implemented("api-ms-win-nonexistent-l99-99-99.dll") is False
        assert host.api_set_implemented("ext-ms-win-nonexistent-l1-1-0") is False
    # The provider's API set is one this host's loader implements.
    assert observation.api_sets == {SYNCH: True}, raw
    for oid in ("forge_zone", "gate", "tools", "provider", "seed_config"):
        facts = observation.objects[oid]
        assert facts.exists is True and facts.kind is not None, oid
        assert all(isinstance(m, int) for m in facts.access.values()), oid
    assert observation.objects["run_home"].exists is False
    assert observation.objects["seed_config"].sha256 == hashlib.sha256(b"seed").hexdigest()
    report = evaluate(c, observation)
    object_codes = {f["code"] for f in report["findings"] if f["subject"].startswith("object")}
    assert object_codes == set(), report["findings"]
    ours = [p for p in c.protected_ancestors if os.path.normcase(p).startswith(
        os.path.normcase(str(tmp_path)))]
    assert ours and all(isinstance(observation.ancestors[p][guest], int) for p in ours)
    # The loading closure: the provider's tables were read from the bytes the
    # contract names, its helper beside it was followed, and the system's own
    # modules were found in this host's system directory. The guest stands in
    # for the runner here, and whether it may read those depends on the host,
    # so only a system module may lack its access.
    system = observation.system_directory
    assert system and os.path.isdir(system)
    codex = observation.module(str(provider))
    assert (codex.image, codex.machine, codex.static, codex.delayed) == (
        True, AMD64, FILES["c:\\zf\\codex\\codex.exe"][0], FILES["c:\\zf\\codex\\codex.exe"][1])
    assert codex.sha256 == c.object("provider").sha256
    assert observation.module(str(helper)).image is True
    assert observation.module(os.path.join(system, "kernel32.dll")).exists is True
    loading = [f for f in report["findings"] if f["subject"] == "image provider as runner"]
    assert {f["code"] for f in loading} <= {"MODULE_ACCESS"}, loading
    assert all(os.path.normcase(system) in os.path.normcase(f["detail"]) for f in loading)
    # A module planted beside the provider, under a system module's name, is
    # one the contract does not name, and the loader would take it first.
    (root / "codex" / "ole32.dll").write_bytes(b"planted")
    _icacls(seed, "/grant", f"*{guest}:(M)")
    with windows_host() as host:
        report = evaluate(c, observe(c, host))
    assert {(f["code"], f["subject"]) for f in report["findings"]
            if f["subject"].startswith("object")} == {("ACCESS_EXCESS", "object seed_config")}
    assert [f["detail"] for f in report["findings"] if f["code"] == "MODULE_UNDECLARED"] == [
        f"{root / 'codex' / 'ole32.dll'}, which {provider} imports, is not one of the "
        "contract's files"]
