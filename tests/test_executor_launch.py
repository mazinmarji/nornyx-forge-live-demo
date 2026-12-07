"""The launch plan: what a start decides before anything starts, as data."""

from __future__ import annotations

import dataclasses
import json
import pickle
import sys

import pytest

from nornyx_forge.executor_contract import ADMINISTRATORS_SID, DesktopPolicy, load_contract
from nornyx_forge.executor_launch import (
    BATCH_LOGON_SID,
    CREATION_FLAGS,
    INTERACTIVE_LOGON_SID,
    JOB_BREAKAWAY_LIMITS,
    JOB_LIMIT_FLAGS,
    MAX_TIMEOUT_SECONDS,
    RUN_DESKTOP_ACCESS,
    RUN_STATION_ACCESS,
    LaunchRefused,
    ObservedProcess,
    RunObservation,
    Secret,
    Station,
    TokenFacts,
    command_line_units,
    desktop_plan,
    disclosed,
    judge_process_token,
    judge_token,
    plan_launch,
    windows_command_line,
)
from tests.executor_fixtures import (
    RUNNER,
    SANDBOX_OFFLINE,
    SANDBOX_ONLINE,
    contract,
    contract_document,
    passing_token,
)

KEY = "sk-synthetic-0123456789"
ENV = {"PATH": "C:\\Windows\\System32", "ProgramData": "C:\\ProgramData",
       "SystemRoot": "C:\\Windows", "TEMP": "C:\\zr\\codex\\run\\tmp",
       "TMP": "C:\\zr\\codex\\run\\tmp", "USERPROFILE": "C:\\zr\\codex\\run\\profile"}


def _keyed_contract(policy: str | None = None):
    doc = contract_document()
    doc["environment"]["names"].append("PROVIDER_KEY")
    if policy is not None:
        doc["desktop_policy"] = policy
    return load_contract(doc)


def _plan(c=None, **overrides):
    c = c or _keyed_contract()
    kwargs = dict(run_id="r1", runner="runner", image="provider",
                  arguments=["exec", "--json"], working_directory="run_home",
                  environment={**ENV, "PROVIDER_KEY": Secret(KEY)}, timeout_seconds=600)
    kwargs.update(overrides)
    return plan_launch(c, **kwargs)


def _refusal(c=None, **overrides) -> tuple[str, ...]:
    with pytest.raises(LaunchRefused) as e:
        _plan(c, **overrides)
    return e.value.problems


# --- a plan ---------------------------------------------------------------------

def test_a_plan_fixes_the_start():
    plan = _plan()
    assert plan.account_sid == RUNNER
    assert plan.executable == "C:\\zf\\codex\\codex.exe"
    assert plan.command_line == '"C:\\zf\\codex\\codex.exe" exec --json'
    assert plan.working_directory == "C:\\zr\\codex\\run"
    assert plan.creation_flags == CREATION_FLAGS == 0x0800_0404
    assert plan.job_limit_flags == JOB_LIMIT_FLAGS == 0x2400
    assert plan.job_limit_flags & JOB_BREAKAWAY_LIMITS == 0
    assert plan.timeout_seconds == 600
    assert plan.contract_sha256 == _keyed_contract().sha256


def test_a_plan_observes_the_runner_and_every_sandbox_account():
    plan = _plan()
    expected = tuple(sorted({RUNNER, SANDBOX_OFFLINE, SANDBOX_ONLINE}))
    assert plan.observed_sids == expected
    assert plan.as_document()["observed_sids"] == list(expected)
    assert plan.as_document()["schema"] == "nornyx.forge.executor_launch_plan.v2"


def test_the_environment_is_exactly_the_contracts_names_sorted_without_case():
    plan = _plan()
    assert [n for n, _ in plan.environment] == [
        "PATH", "ProgramData", "PROVIDER_KEY", "SystemRoot", "TEMP", "TMP", "USERPROFILE"]


def test_the_block_is_nul_separated_and_reveals_the_secret_only_there():
    plan = _plan()
    block = plan.environment_block()
    assert block.endswith("USERPROFILE=C:\\zr\\codex\\run\\profile\0\0")
    assert f"PROVIDER_KEY={KEY}\0" in block
    assert block.count("\0") == len(plan.environment) + 1
    assert KEY not in repr(plan) and KEY not in str(plan)
    document = json.dumps(plan.as_document())
    assert KEY not in document
    assert {"name": "PROVIDER_KEY", "withheld": True} in plan.as_document()["environment"]
    assert plan.secrets == (("PROVIDER_KEY", plan.environment[2][1]),)


def test_a_plan_with_no_secret_holds_none():
    c = contract()
    plan = _plan(c, environment=dict(ENV))
    assert plan.secrets == ()


# --- a secret ---------------------------------------------------------------------

def test_a_secret_never_shows_its_value():
    s = Secret(KEY)
    for shown in (repr(s), str(s), f"{s}", f"{s!r}", f"{s:>40}", "%s" % s):
        assert KEY not in shown
    assert s.reveal() == KEY
    with pytest.raises(TypeError):
        pickle.dumps(s)
    with pytest.raises(TypeError):
        Secret(b"bytes")  # type: ignore[arg-type]


# --- refusals ---------------------------------------------------------------------

def test_every_reason_is_reported_at_once():
    problems = _refusal(run_id="Bad Id", runner="sandbox_offline", image="gate",
                        working_directory="gate", arguments=["ok", "a\0b", 7],
                        environment={"PATH": "x\0y", "EXTRA": "1"}, timeout_seconds=0)
    assert problems == (
        "run_id 'Bad Id' is not 1 to 32 of a-z, 0-9 and '-', starting with a letter or digit",
        "'sandbox_offline' is a sandbox principal, not a runner",
        "no image of the contract is 'gate' opened by 'sandbox_offline'",
        "working_directory 'gate' is a provisioned file, not a run directory",
        "arguments[1] holds a NUL",
        "arguments[2] is not a str",
        "the environment has no value for 'PROVIDER_KEY', which the contract names",
        "the environment has no value for 'ProgramData', which the contract names",
        "the environment has no value for 'SystemRoot', which the contract names",
        "the environment has no value for 'TEMP', which the contract names",
        "the environment has no value for 'TMP', which the contract names",
        "the environment has no value for 'USERPROFILE', which the contract names",
        "the environment supplies 'EXTRA', which the contract does not name",
        "the value of 'PATH' holds a NUL",
        "timeout_seconds 0 is not a whole number of seconds from 1 to 86400",
    )


@pytest.mark.parametrize("run_id, ok", [
    ("a", True), ("0-run", True), ("a" * 32, True), ("a" * 33, False), ("", False),
    ("-a", False), ("Run", False), ("a_b", False), ("a.b", False), (7, False)])
def test_the_run_id_names_objects_so_its_alphabet_is_narrow(run_id, ok):
    if ok:
        assert _plan(run_id=run_id).run_id == run_id
    else:
        assert any(p.startswith("run_id ") for p in _refusal(run_id=run_id))


def test_an_unknown_runner_is_refused():
    assert "runner 'nobody' is not a principal of the contract" in _refusal(runner="nobody")


def test_a_disabled_runner_is_refused():
    doc = contract_document()
    doc["environment"]["names"].append("PROVIDER_KEY")
    next(p for p in doc["principals"] if p["id"] == "runner")["enabled"] = False
    assert "runner 'runner' is a disabled account" in _refusal(load_contract(doc))


def test_an_image_loaded_in_another_process_is_not_started():
    doc = contract_document()
    doc["environment"]["names"].append("PROVIDER_KEY")
    doc["images"].append({"object": "provider_helper", "opened_by": "runner",
                          "in_process_of": "provider", "search": "application"})
    problems = _refusal(load_contract(doc), image="provider_helper")
    assert problems == ("'provider_helper' is loaded in the process of 'provider', "
                        "not a process's executable",)


@pytest.mark.parametrize("arguments", ["exec --json", b"exec"])
def test_arguments_given_as_one_string_are_refused_not_split(arguments):
    assert _refusal(arguments=arguments) == (
        "arguments is a sequence of arguments, not one string",)


def test_a_command_line_the_token_start_cannot_take_is_refused():
    """The runner's process starts through CreateProcessWithTokenW, which
    takes 1024 characters, not CreateProcess's 32766."""
    exe = len('"C:\\zf\\codex\\codex.exe" ')
    assert len(_plan(arguments=["a" * (1_023 - exe)]).command_line) == 1_023
    assert _refusal(arguments=["a" * (1_024 - exe)]) == (
        "the command line is 1024 UTF-16 code units; "
        "CreateProcessWithTokenW takes at most 1023",)


def test_the_command_line_is_measured_in_utf16_code_units():
    """A character outside the Basic Multilingual Plane is one to len() and
    two to the wide command line the call takes, so the limit is counted in
    UTF-16 code units."""
    exe = len('"C:\\zf\\codex\\codex.exe" ')
    wide = "\U0001F600"
    fits = (1_023 - exe) // 2
    assert command_line_units(_plan(arguments=[wide * fits]).command_line) == exe + 2 * fits
    over = fits + 1
    command_line = f'"C:\\zf\\codex\\codex.exe" {wide * over}'
    assert len(command_line) < 1_023 < command_line_units(command_line)
    assert _refusal(arguments=[wide * over]) == (
        f"the command line is {exe + 2 * over} UTF-16 code units; "
        "CreateProcessWithTokenW takes at most 1023",)


def test_an_unknown_working_directory_is_refused():
    assert ("working_directory 'nowhere' is not an object of the contract"
            in _refusal(working_directory="nowhere"))


@pytest.mark.parametrize("value", ["x\0", Secret("k\0"), 5, None, b"bytes"])
def test_an_environment_value_is_a_str_or_secret_without_nul(value):
    problems = _refusal(environment={**ENV, "PROVIDER_KEY": value})
    assert len(problems) == 1 and "'PROVIDER_KEY'" in problems[0]


def test_a_name_differing_only_in_case_is_not_the_contracts_name():
    env = {**ENV, "provider_key": Secret(KEY)}
    assert _refusal(environment=env) == (
        "the environment has no value for 'PROVIDER_KEY', which the contract names",
        "the environment supplies 'provider_key', which the contract does not name")


@pytest.mark.parametrize("timeout", [0, -1, MAX_TIMEOUT_SECONDS + 1, True, 1.5, "60", None])
def test_the_timeout_is_whole_seconds_within_a_day(timeout):
    assert any(p.startswith("timeout_seconds ") for p in _refusal(timeout_seconds=timeout))


def test_the_timeout_bounds_are_inclusive():
    assert _plan(timeout_seconds=1).timeout_seconds == 1
    assert _plan(timeout_seconds=MAX_TIMEOUT_SECONDS).timeout_seconds == MAX_TIMEOUT_SECONDS


# --- the desktop ------------------------------------------------------------------

def test_the_null_policy_names_nothing_and_makes_nothing():
    d = desktop_plan(DesktopPolicy.NULL, "r1")
    assert (d.station, d.station_name, d.desktop_name) == (Station.INHERITED, None, None)
    assert not d.create_station and not d.create_desktop
    assert d.station_access is None and d.desktop_access is None


def test_a_private_station_is_made_with_its_one_desktop():
    """Windows names the station after the logon session it is made in: a
    station cannot be made under a chosen name."""
    d = desktop_plan(DesktopPolicy.PRIVATE_STATION, "r1")
    assert (d.station, d.station_name, d.desktop_name) == (
        Station.PRIVATE, None, "Default")
    assert d.create_station and d.create_desktop
    assert (d.station_access, d.desktop_access) == (RUN_STATION_ACCESS, RUN_DESKTOP_ACCESS)
    # WINSTA_ALL_ACCESS and READ_CONTROL, which a separate account's user32
    # needs on its station (measured); no other standard right.
    assert RUN_STATION_ACCESS == 0x037F | 0x00020000


def test_a_per_run_desktop_changes_nothing_of_the_interactive_station():
    d = desktop_plan(DesktopPolicy.PER_RUN_DESKTOP_IN_INTERACTIVE_STATION, "r1")
    assert (d.station, d.station_name, d.desktop_name) == (
        Station.INTERACTIVE, None, "nornyx-run-r1")
    assert not d.create_station and d.create_desktop
    assert (d.station_access, d.desktop_access) == (None, 0xC7)


@pytest.mark.parametrize("policy", list(DesktopPolicy))
def test_the_plan_takes_the_contracts_desktop_policy(policy):
    plan = _plan(_keyed_contract(policy.value), run_id="r2")
    assert plan.desktop == desktop_plan(policy, "r2")
    assert plan.as_document()["desktop"]["policy"] == policy.value


# --- the command line -------------------------------------------------------------

def _reference_parse(line: str) -> list[str]:
    """CommandLineToArgvW's rules: the program is read to its closing quote,
    or to white space, with no escape; then 2n backslashes and a quote are n
    backslashes and a toggle, 2n+1 are n and a literal quote, and a doubled
    quote inside quotes is a literal quote."""
    i, n = 0, len(line)
    if line.startswith('"'):
        end = line.index('"', 1)
        args, i = [line[1:end]], end + 1
    else:
        while i < n and line[i] not in " \t":
            i += 1
        args = [line[:i]]
    while True:
        while i < n and line[i] in " \t":
            i += 1
        if i >= n:
            return args
        arg, quoted = [], False
        while i < n and (quoted or line[i] not in " \t"):
            if line[i] == "\\":
                j = i
                while j < n and line[j] == "\\":
                    j += 1
                if j < n and line[j] == '"':
                    arg.append("\\" * ((j - i) // 2))
                    if (j - i) % 2:
                        arg.append('"')
                        i = j + 1
                    else:
                        i = j
                else:
                    arg.append("\\" * (j - i))
                    i = j
            elif line[i] == '"':
                if quoted and i + 1 < n and line[i + 1] == '"':
                    arg.append('"')
                    i += 2
                else:
                    quoted = not quoted
                    i += 1
            else:
                arg.append(line[i])
                i += 1
        args.append("".join(arg))


ARGUMENTS = ["plain", "", "two words", "tab\there", 'say "hi"', 'back\\"slash',
             "trailing\\", "trailing\\\\", "\\", "\\\\", "a\\b\\c", 'q"', '"', '""',
             "ends with space ", "naïve ünïcode", "new\nline", "--flag=a b"]


@pytest.mark.parametrize("arg", ARGUMENTS)
def test_each_argument_round_trips_through_the_windows_parse(arg):
    argv = ["C:\\Program Files\\p\\p.exe", arg, "after"]
    assert _reference_parse(windows_command_line(argv)) == argv


def test_the_whole_list_round_trips_and_this_hosts_parser_agrees():
    argv = ["C:\\Program Files\\p\\p.exe", *ARGUMENTS]
    line = windows_command_line(argv)
    assert _reference_parse(line) == argv
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        shell = ctypes.WinDLL("shell32")
        shell.CommandLineToArgvW.restype = ctypes.POINTER(wintypes.LPWSTR)
        shell.CommandLineToArgvW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_int)]
        count = ctypes.c_int()
        parsed = shell.CommandLineToArgvW(line, ctypes.byref(count))
        try:
            assert [parsed[k] for k in range(count.value)] == argv
        finally:
            ctypes.windll.kernel32.LocalFree(parsed)


@pytest.mark.parametrize("argv", [[], [""], ['C:\\a"b.exe']])
def test_a_program_path_that_cannot_be_read_back_is_refused(argv):
    with pytest.raises(ValueError):
        windows_command_line(argv)


# --- the token --------------------------------------------------------------------

LOGON = "S-1-5-5-0-123456"


def _facts(**overrides) -> TokenFacts:
    """A passing token with `overrides`; groups given alone are all enabled."""
    if "groups" in overrides and "group_attributes" not in overrides:
        overrides["group_attributes"] = tuple(sorted((s, 0x7) for s in overrides["groups"]))
    return dataclasses.replace(passing_token(RUNNER, LOGON), **overrides)


def test_a_runners_batch_token_passes():
    assert judge_token(_plan(), _facts()) == []


@pytest.mark.parametrize("overrides", [
    {"integrity_rid": 0x1000},
    {"group_attributes": tuple(sorted(passing_token(RUNNER, LOGON).group_attributes
                                      + ((ADMINISTRATORS_SID, 0x10),)))},
])
def test_low_integrity_and_a_deny_only_administrators_pass(overrides):
    assert judge_token(_plan(), _facts(**overrides)) == []


@pytest.mark.parametrize("overrides, expected", [
    ({"user_sid": "S-1-5-21-9-9-9-1001"}, ["belongs to S-1-5-21-9-9-9-1001"]),
    ({"groups": frozenset({"S-1-5-32-545"})}, ["is not a batch logon's"]),
    ({"groups": frozenset({BATCH_LOGON_SID, INTERACTIVE_LOGON_SID})}, ["interactive logon's"]),
    ({"logon_sid": None}, ["carries no logon SID"]),
    ({"logon_sid": "not-a-sid"}, ["carries no logon SID"]),
    ({"elevated": True}, ["is elevated"]),
    ({"groups": frozenset({BATCH_LOGON_SID, ADMINISTRATORS_SID})},
     ["Administrators enabled", "Administrators other than deny-only"]),
    ({"integrity_rid": None}, ["integrity level was not read"]),
    ({"integrity_rid": 0x3000}, ["integrity 0x3000, not below High"]),
    ({"integrity_rid": 0x4000}, ["integrity 0x4000, not below High"]),
    ({"elevation_type": None}, ["elevation type was not read"]),
    ({"elevation_type": 2}, ["elevation type 2"]),
    ({"elevation_type": 3}, ["elevation type 3"]),
    ({"linked_token": None}, ["linked token was not read"]),
    ({"linked_token": True}, ["has a linked token"]),
    ({"session_id": None}, ["session was not read"]),
    ({"group_attributes": None}, ["groups' attributes were not read"]),
    # Present and not enabled is not enough: only deny-only is.
    ({"group_attributes": tuple(sorted(passing_token(RUNNER, LOGON).group_attributes
                                       + ((ADMINISTRATORS_SID, 0x0),)))},
     ["Administrators other than deny-only"]),
    # The enabled groups are checked against every group's attributes.
    ({"group_attributes": tuple((s, 0x0) if s == "S-1-5-32-545" else (s, a)
                                for s, a in passing_token(RUNNER, LOGON).group_attributes)},
     ["enabled groups do not match"]),
])
def test_any_other_token_is_refused(overrides, expected):
    problems = judge_token(_plan(), _facts(**overrides))
    assert len(problems) == len(expected), problems
    for problem, text in zip(problems, expected, strict=True):
        assert text in problem and problem.startswith(("the logon's token", "whether the "
                                                       "logon's token")), problems


def test_every_unread_fact_is_refused_at_once():
    facts = TokenFacts(RUNNER, LOGON, frozenset({BATCH_LOGON_SID, LOGON}), False)
    problems = judge_token(_plan(), facts)
    assert len(problems) == 5 and all("not read" in p for p in problems), problems


def test_the_process_token_is_judged_alike_and_must_be_the_logons():
    plan, logon = _plan(), _facts()
    assert judge_process_token(plan, logon, _facts()) == []
    problems = judge_process_token(plan, logon, _facts(integrity_rid=0x3000))
    assert problems == ["the process's token is at integrity 0x3000, not below High"]
    problems = judge_process_token(plan, logon, _facts(logon_sid="S-1-5-5-0-9"))
    assert len(problems) == 1 and "is not the judged logon's" in problems[0]
    problems = judge_process_token(plan, logon, _facts(user_sid="S-1-5-21-9-9-9-1001"))
    assert len(problems) == 2 and all(p.startswith("the process's token") for p in problems)


def test_token_facts_document_every_fact():
    document = _facts().as_document()
    assert set(document) == {"user_sid", "logon_sid", "groups", "elevated", "integrity_rid",
                             "group_attributes", "elevation_type", "linked_token",
                             "session_id"}
    assert {"sid": LOGON, "attributes": 0xC0000007} in document["group_attributes"]
    assert TokenFacts(RUNNER, None, frozenset(), False).as_document()[
        "group_attributes"] is None


# --- the observation --------------------------------------------------------------

def test_an_observation_is_complete_only_with_a_listing_and_no_error():
    seen = (ObservedProcess(7, RUNNER, 1, "codex.exe"),)
    whole = RunObservation((RUNNER,), 0.05, 2, seen, ("9 x.exe",), ())
    assert whole.complete
    assert not RunObservation((RUNNER,), 0.05, 0, (), (), ()).complete
    assert not RunObservation((RUNNER,), 0.05, 2, seen, (), ("OSError: listing",)).complete
    document = whole.as_document()
    assert document["complete"] is True and document["unattributed"] == ["9 x.exe"]
    assert document["processes"] == [
        {"pid": 7, "owner_sid": RUNNER, "session_id": 1, "image": "codex.exe"}]


# --- disclosure -------------------------------------------------------------------

@pytest.mark.parametrize("blob, found", [
    (f"key is {KEY}\n".encode(), ("PROVIDER_KEY",)),
    (f"key is {KEY}".encode("utf-16-le"), ("PROVIDER_KEY",)),
    (b"nothing to see", ()),
    (KEY[:-1].encode(), ()),
])
def test_a_secret_in_captured_output_is_named(blob, found):
    assert disclosed(_plan(), b"", blob) == found


def test_an_empty_secret_cannot_be_disclosed():
    plan = _plan(environment={**ENV, "PROVIDER_KEY": Secret("")})
    assert disclosed(plan, b"anything") == ()
