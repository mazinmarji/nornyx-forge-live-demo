r"""The opt-in provider start through the hash-pinned run-act gate.

What is held here, and how. No provider is started and no gate is run: every
test that reaches the start replaces the runner with a recorder, or -- in the
Windows-only tests -- starts a real `powershell.exe -Command` on a STUB
written by this module, which has the gate's parameter names and nothing else
of it. It starts no process; it reports what each parameter received, and the
bytes of its standard input, as base64. The Windows-only tests measure
TRANSPORT ONLY: that the vector this module builds reaches a PowerShell 5.1
parameter block as it was sent, and that the gate process reads the standard
input Forge was given. They establish nothing about the gate itself.

Groups:

- the pin and the exact vector, for each worker, against the vector the same
  worker builds on today's path;
- `launch=None` as today, for each worker: the same result, the same
  `subprocess.run` call, `_provider_env()` and the timeout, and the gate code
  never reached;
- the refusals, each before any process: a mismatched or unreadable script,
  a standard input that is not a pipe, no system directory, every malformed
  field, a NUL, a lone surrogate, an over-long line; and the shapes a command
  line would misread, carried rather than refused;
- the environment: constructed, the allowlist only, no key name or value, and
  PowerShell named by the system directory, never by PATH or SystemRoot;
- the exit-code mapping through an injected runner, and the script's hold
  released after the run and on every refusal after the read;
- eligibility unchanged in both modes;
- on Windows: the round trip of an argument array through a real
  `powershell.exe -Command` (dashes, trailing whitespace, empty elements,
  every single-quote character, double quotes and backslashes, newlines,
  non-ASCII, and goals at the Provider Contract's ceiling), `-File`
  shown unable to carry an array, the held script refusing writers while
  PowerShell still reads it, a script PowerShell refuses to run never read as
  exit 0, the input check accepting only a pipe, the gate reading Forge's
  standard input unread, and the system directory read from the operating
  system.
"""

from __future__ import annotations

import ast
import base64
import dataclasses
import hashlib
import inspect
import os
import re
import subprocess
import sys
from pathlib import Path, PureWindowsPath

import pytest

from nornyx_forge import claude_worker, codex_worker, provider_gate
from nornyx_forge.claude_worker import ClaudeCodeWorker
from nornyx_forge.codex_worker import CodexWorker
from nornyx_forge.provider_contract import (
    PROVIDER_CONFINEMENT,
    TIMEOUT_RETURNCODE,
    ProviderTask,
    UNAVAILABLE_RETURNCODE,
    classify_result,
    governed_build_eligibility,
    result_from_worker,
)
from nornyx_forge.provider_gate import (
    GATE_ENVIRONMENT_INHERITED,
    GateLaunch,
    LaunchVia,
    build_gate_argv,
    build_gate_environment,
)

ROOT = Path(__file__).resolve().parents[1]

#: Written out here, not read from the module: the value the reviewed gate
#: script hashes to. A change to the module's constant is a red test.
REVIEWED_RUN_ACT_SHA256 = "2b788b7d7bf0d2a9b36175d128c077f4bcf526d99501888a31ce5dfc130034b3"

SYSTEM = "C:\\Windows\\System32"
POWERSHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
#: Absolute by this host's rules, as the script path must be: it is opened here.
GATE = str(Path(ROOT.anchor, "Gate Zone", "gate", "run-act.ps1"))
CLAUDE_EXE = "C:\\Provider Zone\\claude\\claude.exe"
CODEX_EXE = "C:\\Provider Zone\\codex\\codex.exe"

windows_only = pytest.mark.skipif(
    os.name != "nt",
    reason="Windows is the subject: these start a real Windows PowerShell 5.1 on a stub, "
           "hold a file with a Windows share mode, and read the console and system "
           "directory through kernel32; the windows-runtime CI job runs them all",
)


class Recorder:
    """The injected runner: records what would have been started, starts nothing."""

    def __init__(self, returncode: int = 0) -> None:
        self.returncode = returncode
        self.calls: list[tuple[tuple[str, ...], dict[str, str], str]] = []

    def __call__(self, argv, env, cwd):
        self.calls.append((argv, env, cwd))
        return self.returncode


@pytest.fixture
def script(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A stand-in script whose digest the pin is patched to, so the hash check
    passes and the start is reached. Tests of the real pin use other bytes."""
    path = tmp_path / "stand-in-gate.ps1"
    path.write_bytes(b"# a stand-in; never executed by these tests\n")
    monkeypatch.setattr(provider_gate, "PINNED_RUN_ACT_SHA256",
                        hashlib.sha256(path.read_bytes()).hexdigest())
    return path


@pytest.fixture
def seams(monkeypatch: pytest.MonkeyPatch) -> Recorder:
    """The Windows-only defaults replaced, for a run on any host: a system
    directory, a standard input that is a pipe, and a recording runner. The
    script read is the real one."""
    recorder = Recorder()
    monkeypatch.setattr(provider_gate, "_system_directory", lambda: SYSTEM)
    monkeypatch.setattr(provider_gate, "_input_is_pipe", lambda: True)
    monkeypatch.setattr(provider_gate, "_run_with_standard_input", recorder)
    return recorder


def _launch(gate: str | Path = GATE, exe: str = CLAUDE_EXE, role: str = "claude",
            policy: str = "Bypass") -> GateLaunch:
    return GateLaunch(gate_script=str(gate), provider_exe=exe, role=role,
                      execution_policy=policy)


def _direct_command(monkeypatch: pytest.MonkeyPatch, worker, workspace: Path) -> tuple[str, ...]:
    """The vector the worker hands `subprocess.run` on today's path, captured
    without starting anything."""
    seen: list[tuple[str, ...]] = []

    def fake_run(command, **kwargs):
        seen.append(tuple(command))
        return subprocess.CompletedProcess(command, 0, b"", b"")

    with monkeypatch.context() as patch:
        patch.setattr(subprocess, "run", fake_run)
        worker.run(role="builder", goal='build "it"\nnow', workspace=workspace,
                   allowed_tools=("Read", "Write"), max_turns=7, timeout_seconds=30)
    [command] = seen
    return command


def _run_gate(worker, workspace: Path):
    return worker.run(role="builder", goal='build "it"\nnow', workspace=workspace,
                      allowed_tools=("Read", "Write"), max_turns=7, timeout_seconds=30)


def _no_process(monkeypatch: pytest.MonkeyPatch) -> None:
    """Any process start anywhere in this test fails it."""
    def refuse(*args, **kwargs):
        raise AssertionError("a process was started")
    monkeypatch.setattr(subprocess, "Popen", refuse)
    monkeypatch.setattr(subprocess, "run", refuse)


def _refused(result) -> None:
    assert result.success is False
    assert result.returncode == provider_gate.REFUSED_BEFORE_START_RETURNCODE
    assert "refused before any process started" in result.output


#: PowerShell's single-quote characters: inside a single-quoted string each
#: one ends it, and each doubled is that character once.
SINGLE_QUOTES = "'\u2018\u2019\u201a\u201b"
_LITERAL = re.compile("'(?:[^" + SINGLE_QUOTES + "]|[" + SINGLE_QUOTES + "]{2})*'")


def _quoted(text: str) -> str:
    """This module's own spelling of a PowerShell single-quoted literal, written
    out here, not read from the module under test."""
    return "'" + "".join(c + c if c in SINGLE_QUOTES else c for c in text) + "'"


def _unquoted(literal: str) -> str:
    body = literal[1:-1]
    out, i = [], 0
    while i < len(body):
        out.append(body[i])
        i += 2 if body[i] in SINGLE_QUOTES else 1
    return "".join(out)


def _command(argv: tuple[str, ...]) -> str:
    """The PowerShell command a vector carries: the argument after -Command."""
    assert argv[-2] == "-Command"
    return argv[-1]


def _expected_command(script, role: str, exe: str, args) -> str:
    return ("$ErrorActionPreference = 'Stop'; & " + _quoted(str(script))
            + " -Action Run -AuthorizedSha256 " + _quoted(provider_gate.PINNED_RUN_ACT_SHA256)
            + " -Role " + _quoted(role) + " -ProviderExe " + _quoted(exe)
            + " -ProviderArgs ([string[]]@(" + ", ".join(_quoted(a) for a in args)
            + ")); exit $LASTEXITCODE")


def _carried_args(argv: tuple[str, ...]) -> list[str]:
    """The argument array, read back from the command's own literals."""
    command = _command(argv)
    head, _, tail = command.partition(" -ProviderArgs ([string[]]@(")
    assert head and tail.endswith(")); exit $LASTEXITCODE")
    body = tail[: -len(")); exit $LASTEXITCODE")]
    literals = _LITERAL.findall(body)
    assert ", ".join(literals) == body
    return [_unquoted(literal) for literal in literals]


# ---------------------------------------------------------------------------
# The pin and the exact vector
# ---------------------------------------------------------------------------

def test_the_pin_is_the_reviewed_gate_script_digest():
    assert provider_gate.PINNED_RUN_ACT_SHA256 == REVIEWED_RUN_ACT_SHA256
    assert {member.name: member.value for member in LaunchVia} == {
        "DIRECT": "direct", "D3G_GATE": "d3g_gate"}
    assert _launch().via is LaunchVia.D3G_GATE
    assert dataclasses.fields(GateLaunch)[0].name == "gate_script"
    assert [field.name for field in dataclasses.fields(GateLaunch)] == [
        "gate_script", "provider_exe", "role", "execution_policy"]
    with pytest.raises(dataclasses.FrozenInstanceError):
        _launch().role = "codex"  # type: ignore[misc]


@pytest.mark.parametrize("worker_class, exe, role", [
    (ClaudeCodeWorker, CLAUDE_EXE, "claude"),
    (CodexWorker, CODEX_EXE, "codex"),
], ids=["claude", "codex"])
def test_the_gate_vector_is_exact_and_carries_todays_worker_arguments(
        worker_class, exe, role, tmp_path, monkeypatch, script, seams):
    """The whole vector, element by element, for each worker, and the whole
    command it carries: `-ProviderArgs` is an array of exactly the arguments
    the same worker builds today, one literal per argument."""
    monkeypatch.setattr(worker_class, "available", lambda self: True)
    direct = _direct_command(monkeypatch, worker_class(exe), tmp_path)
    result = _run_gate(worker_class(exe, launch=_launch(script, exe, role)), tmp_path)
    [(argv, env, cwd)] = seams.calls
    assert argv[:-1] == (POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy",
                         "Bypass", "-Command")
    assert _command(argv) == _expected_command(script, role, exe, direct[1:])
    assert _carried_args(argv) == list(direct[1:])
    assert direct[0] == exe and result.command == argv and cwd == SYSTEM
    assert result.success is False and result.returncode == provider_gate.GATE_RAN_RETURNCODE


def test_build_gate_argv_spells_only_the_run_action():
    """The vector's own switches, read from the code, and the command's skeleton:
    with every literal blanked, exactly one action, `Run`, and four parameters.
    No other action, and no switch, is spelled where the vector is built; a
    worker argument that reads like one is inside a literal."""
    tree = ast.parse(inspect.getsource(build_gate_argv).strip())
    literals = [node.value for node in ast.walk(tree)
                if isinstance(node, ast.Constant) and isinstance(node.value, str)]
    assert [value for value in literals if value.startswith("-")] == [
        "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "-Command"]
    argv = build_gate_argv(_launch(), ("-p", "x y", "-NoCredential", "-Action Release"),
                           system_dir=SYSTEM)
    skeleton = _LITERAL.sub("''", _command(argv))
    assert skeleton == ("$ErrorActionPreference = ''; & '' -Action Run -AuthorizedSha256 '' "
                        "-Role '' -ProviderExe '' -ProviderArgs ([string[]]@('', '', '', '')); "
                        "exit $LASTEXITCODE")
    for absent in ("-NoCredential", "RecordStep7", "Release", "CloseNothingReleased",
                   "-Step7Result", "-Confirmation", "-CycleId", "-Diagnostic", "Diagnose"):
        assert absent not in skeleton and absent not in argv


# ---------------------------------------------------------------------------
# launch=None is today's path
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("worker_class, module", [
    (ClaudeCodeWorker, claude_worker), (CodexWorker, codex_worker)], ids=["claude", "codex"])
def test_launch_none_starts_the_provider_exactly_as_today(worker_class, module, tmp_path,
                                                          monkeypatch):
    """The default and an explicit None make the same `subprocess.run` call --
    the vector, `cwd`, capture, the timeout and `_provider_env()` -- give equal
    results, and never reach the gate code."""
    monkeypatch.setenv("FORGE_SECRET_DECOY", "decoy")
    monkeypatch.setattr(worker_class, "available", lambda self: True)

    def gate_reached(*args, **kwargs):
        raise AssertionError("the gate path was reached with launch=None")
    monkeypatch.setattr(module, "launch_through_gate", gate_reached)
    calls: list[tuple[tuple[str, ...], dict]] = []

    def fake_run(command, **kwargs):
        calls.append((tuple(command), kwargs))
        return subprocess.CompletedProcess(command, 0, b'{"session_id": "s-1"}', b"")
    monkeypatch.setattr(subprocess, "run", fake_run)
    results = [worker.run(role="builder", goal="g", workspace=tmp_path,
                          allowed_tools=("Read",), max_turns=3, timeout_seconds=41)
               for worker in (worker_class("tool"), worker_class("tool", launch=None))]
    assert results[0] == results[1]
    assert calls[0] == calls[1]
    command, kwargs = calls[0]
    assert command[0] == "tool"
    assert kwargs == {"cwd": tmp_path, "capture_output": True, "check": False,
                      "timeout": 41, "env": module._provider_env()}
    assert "FORGE_SECRET_DECOY" not in kwargs["env"]
    assert worker_class("tool").launch is None


# ---------------------------------------------------------------------------
# Refusals, each before any process
# ---------------------------------------------------------------------------

def test_a_script_whose_bytes_are_not_the_pinned_bytes_is_refused_before_any_process(
        tmp_path, monkeypatch, seams):
    """The REAL pin, against a script with other bytes: refused, the digest
    named, and no process started anywhere."""
    gate = tmp_path / "run-act.ps1"
    gate.write_bytes(b"Write-Output 'not the reviewed gate'\r\n")
    monkeypatch.setattr(ClaudeCodeWorker, "available", lambda self: True)
    _no_process(monkeypatch)
    result = _run_gate(ClaudeCodeWorker(CLAUDE_EXE, launch=_launch(gate)), tmp_path)
    _refused(result)
    assert hashlib.sha256(gate.read_bytes()).hexdigest() in result.output
    assert REVIEWED_RUN_ACT_SHA256 in result.output
    assert seams.calls == []


@pytest.mark.parametrize("shape", ["missing", "directory"])
def test_a_script_that_is_not_one_regular_file_is_refused_before_any_process(
        shape, tmp_path, monkeypatch, seams):
    gate = tmp_path / "gate.ps1"
    if shape == "directory":
        gate.mkdir()
    monkeypatch.setattr(ClaudeCodeWorker, "available", lambda self: True)
    _no_process(monkeypatch)
    result = _run_gate(ClaudeCodeWorker(CLAUDE_EXE, launch=_launch(gate)), tmp_path)
    _refused(result)
    assert "could not be read as one regular file" in result.output
    assert seams.calls == []


def test_a_standard_input_that_is_not_a_pipe_is_refused_before_the_script_is_read(
        tmp_path, monkeypatch, script, seams):
    """The gate reads the run's credential from its standard input, which is
    Forge's: a console would echo it, a file would hold it, and the NUL device
    carries none. Only a pipe is passed on."""
    monkeypatch.setattr(provider_gate, "_input_is_pipe", lambda: False)
    read: list[str] = []
    monkeypatch.setattr(provider_gate, "_read_script", lambda path: read.append(path))
    monkeypatch.setattr(CodexWorker, "available", lambda self: True)
    result = _run_gate(CodexWorker(CODEX_EXE, launch=_launch(script, CODEX_EXE, "codex")),
                       tmp_path)
    _refused(result)
    assert "standard input is not a pipe" in result.output
    assert seams.calls == [] and read == []


def test_a_host_with_no_system_directory_is_refused(tmp_path, monkeypatch, script, seams):
    monkeypatch.setattr(provider_gate, "_system_directory", lambda: None)
    monkeypatch.setattr(ClaudeCodeWorker, "available", lambda self: True)
    result = _run_gate(ClaudeCodeWorker(CLAUDE_EXE, launch=_launch(script)), tmp_path)
    _refused(result)
    assert "only on Windows" in result.output and result.command == ()
    assert seams.calls == []


def test_the_real_defaults_report_a_system_directory_and_a_pipe_only_on_windows():
    """Off Windows the defaults answer None and False, so the gate path refuses
    there before reading anything."""
    if os.name == "nt":
        assert PureWindowsPath(provider_gate._system_directory()).is_absolute()
    else:
        assert provider_gate._system_directory() is None
        assert provider_gate._input_is_pipe() is False


@pytest.mark.parametrize("change, expected", [
    ({"execution_policy": "Bypass -NoCredential"}, "execution policy"),
    ({"execution_policy": "bypass"}, "execution policy"),
    ({"role": "-NoCredential"}, "role"),
    ({"role": ""}, "role"),
    ({"role": "claude codex"}, "role"),
    ({"role": "c" * 65}, "role"),
    ({"gate_script": "gate\\run-act.ps1"}, "gate_script"),
    ({"gate_script": "C:\\gate\\run\"act.ps1"}, "gate_script"),
    ({"gate_script": "C:\\gate\\run\0act.ps1"}, "gate_script"),
    ({"provider_exe": "claude.exe"}, "provider_exe"),
    ({"role": 7}, "role is not a string"),
], ids=["policy-with-switch", "policy-case", "role-dash", "role-empty", "role-space",
        "role-long", "gate-relative", "gate-quote", "gate-nul", "exe-relative", "role-type"])
def test_every_malformed_field_is_refused_before_any_process(change, expected, tmp_path,
                                                             monkeypatch, seams):
    _no_process(monkeypatch)
    fields = {"gate_script": GATE, "provider_exe": CLAUDE_EXE, "role": "claude",
              "execution_policy": "Bypass", **change}
    result = provider_gate.launch_through_gate(
        GateLaunch(**fields), (fields["provider_exe"], "-p", "x y"),
        role="builder", goal="g", worker="Claude Code worker")
    _refused(result)
    assert expected in result.output
    assert seams.calls == []


def test_a_launch_that_is_not_a_gate_launch_and_a_mismatched_executable_are_refused(
        tmp_path, monkeypatch, seams):
    """The worker's executable must be the gate's provider executable, so the
    recorded command and what the gate starts name one file."""
    _no_process(monkeypatch)
    monkeypatch.setattr(ClaudeCodeWorker, "available", lambda self: True)
    result = _run_gate(ClaudeCodeWorker("claude", launch=_launch()), tmp_path)
    _refused(result)
    assert "is not the gate's provider executable" in result.output
    result = _run_gate(ClaudeCodeWorker(CLAUDE_EXE, launch={"gate_script": GATE}), tmp_path)
    _refused(result)
    assert "not a GateLaunch" in result.output
    for command in ((CLAUDE_EXE, 7), CLAUDE_EXE, ()):
        result = provider_gate.launch_through_gate(_launch(), command, role="r", goal="g",
                                                   worker="w")
        _refused(result)
    assert seams.calls == []


@pytest.mark.parametrize("args", [
    ("-NoCredential",), ("-",), ("--",), ("\u2013NoCredential",), ("\u2014NoCredential",),
    ("\u2015NoCredential",), ('-p"x"',), ("-Action", "Release"), ("-p", "x\n"), ("x\n",),
    ("-p", "x\u3000"), ("",), ("", "x", ""), (), ("it's", "\u2018q\u2019", "''", "'"),
    ("$(whoami)", "`n", "%PATH%", "a;b|c&d"),
], ids=["switch", "dash", "dash-dash", "en-dash", "em-dash", "horizontal-bar", "dash-quote",
        "action", "trailing-newline", "lone-trailing-newline", "trailing-ideographic-space",
        "empty", "empty-elements", "none", "single-quotes", "shell-syntax"])
def test_arguments_a_command_line_would_misread_are_carried_not_refused(
        args, tmp_path, monkeypatch, script, seams):
    """Each argument is one literal of the array, so nothing in it is parsed:
    a value that begins with a dash is never a parameter name, and a value that
    ends in whitespace keeps it. The Windows tests below measure the round trip."""
    result = provider_gate.launch_through_gate(
        _launch(script), (CLAUDE_EXE, *args), role="builder", goal="g",
        worker="Claude Code worker")
    assert len(seams.calls) == 1 and result.returncode == provider_gate.GATE_RAN_RETURNCODE
    [(argv, _env, _cwd)] = seams.calls
    assert _carried_args(argv) == list(args)
    assert _command(argv) == _expected_command(script, "claude", CLAUDE_EXE, args)


def test_a_nul_a_lone_surrogate_and_an_over_long_line_are_refused_before_any_process(
        tmp_path, monkeypatch, script, seams):
    """A NUL cannot reach a process's command line, and a lone surrogate is
    not text: neither is carried. The length bound is Windows'."""
    _no_process(monkeypatch)
    for args, words in ((("-p", "a\0b c"), "holds a NUL"), (("-p", "a\ud800b"), "lone surrogate"),
                        (("-p", "x " * 16500), "over Windows' 32767")):
        result = provider_gate.launch_through_gate(
            _launch(script), (CLAUDE_EXE, *args), role="builder", goal="g",
            worker="Claude Code worker")
        _refused(result)
        assert words in result.output, (args, result.output)
    for field in ("gate_script", "provider_exe"):
        fields = {"gate_script": str(script), "provider_exe": CLAUDE_EXE, "role": "claude",
                  "execution_policy": "Bypass"}
        fields[field] += "\udc80"
        result = provider_gate.launch_through_gate(
            GateLaunch(**fields), (fields["provider_exe"], "-p", "x"), role="builder", goal="g",
            worker="Claude Code worker")
        _refused(result)
        assert "lone surrogate" in result.output
    assert seams.calls == []


#: Goals of exactly the Provider Contract's ceiling, 8000 characters as it
#: counts them (`len`), in the shapes that cost the most of the command line:
#: two UTF-16 units each outside the Basic Multilingual Plane, a single quote
#: doubled, a double quote escaped, and a backslash before one escaped too.
CEILING_GOALS = {
    "ascii": "x" * 8000, "cjk": "\u4e2d" * 8000, "emoji": "\U0001F600" * 8000,
    "mixed": "caf\u00e9 " * 1600, "single-quotes": "'" * 8000,
    "curly-quotes": "\u2019" * 8000, "double-quotes": '"' * 8000,
    "backslash-quote": '\\"' * 4000, "worst-mix": "\U0001F600'\"\u2018" * 2000,
}
assert all(len(goal) == 8000 for goal in CEILING_GOALS.values())


@pytest.mark.parametrize("text", list(CEILING_GOALS.values()), ids=list(CEILING_GOALS))
@pytest.mark.parametrize("worker_class, exe, role", [
    (ClaudeCodeWorker, CLAUDE_EXE, "claude"), (CodexWorker, CODEX_EXE, "codex")],
    ids=["claude", "codex"])
def test_a_goal_at_the_provider_contracts_ceiling_fits_the_command_line(
        text, worker_class, exe, role, tmp_path, monkeypatch, script, seams):
    """The Provider Contract refuses a task goal over 8000 characters, counted
    as Python counts them. Whatever those characters are, each costs at most
    two UTF-16 units of the line, so a goal at the ceiling, inside either
    worker's prompt, is carried and is within Windows' bound."""
    ProviderTask(role="builder", goal=text, workspace=str(tmp_path),
                 allowed_tools=("Read", "Write")).validate()
    monkeypatch.setattr(worker_class, "available", lambda self: True)
    result = worker_class(exe, launch=_launch(script, exe, role)).run(
        role="builder", goal=text, workspace=tmp_path, allowed_tools=("Read", "Write"),
        max_turns=7, timeout_seconds=30)
    assert result.returncode == provider_gate.GATE_RAN_RETURNCODE, result.output
    [(argv, _env, _cwd)] = seams.calls
    assert any(text in arg for arg in _carried_args(argv))
    assert provider_gate._command_line_units(argv) <= provider_gate.WINDOWS_COMMAND_LINE_LIMIT


# ---------------------------------------------------------------------------
# The environment, and PowerShell's own path
# ---------------------------------------------------------------------------

def test_no_key_name_or_value_reaches_the_vector_or_the_environment(tmp_path, monkeypatch,
                                                                    script, seams):
    secrets = {"OPENAI_API_KEY": "sk-openai-sentinel", "ANTHROPIC_API_KEY": "sk-ant-sentinel",
               "CODEX_HOME": "C:\\secret-codex-home", "CLAUDE_CONFIG_DIR": "C:\\secret-claude",
               "FORGE_TOKEN": "forge-bearer-sentinel", "FORGE": "bare-forge-sentinel",
               "forge_lower": "lower-forge-sentinel", "GITHUB_TOKEN": "gh-sentinel"}
    for name, value in secrets.items():
        monkeypatch.setenv(name, value)
    for worker_class, exe, role in ((ClaudeCodeWorker, CLAUDE_EXE, "claude"),
                                    (CodexWorker, CODEX_EXE, "codex")):
        monkeypatch.setattr(worker_class, "available", lambda self: True)
        _run_gate(worker_class(exe, launch=_launch(script, exe, role)), tmp_path)
    assert len(seams.calls) == 2
    for argv, env, _cwd in seams.calls:
        names = {name.casefold() for name in env}
        text = "\0".join([*argv, *env, *env.values()])
        for name, value in secrets.items():
            assert name.casefold() not in names
            assert value not in text
        assert not any(name.startswith("forge") for name in names)


def test_the_environment_is_constructed_from_the_allowlist_and_the_system_directory():
    environ = {"temp": "C:\\t", "UserProfile": "C:\\u", "PATH": "C:\\evil",
               "SystemRoot": "C:\\evil", "ComSpec": "C:\\evil\\cmd.exe", "OTHER": "x",
               "PSModulePath": "C:\\evil\\modules", "OPENAI_API_KEY": "k"}
    env = build_gate_environment(environ, system_dir=SYSTEM)
    assert env == {
        "TEMP": "C:\\t", "USERPROFILE": "C:\\u",
        "SystemRoot": "C:\\Windows", "windir": "C:\\Windows",
        "ComSpec": "C:\\Windows\\System32\\cmd.exe",
        "PATH": "C:\\Windows\\System32;C:\\Windows;C:\\Windows\\System32\\Wbem;"
                "C:\\Windows\\System32\\WindowsPowerShell\\v1.0",
    }
    constructed = {"SystemRoot", "windir", "ComSpec", "PATH"}
    assert set(build_gate_environment(dict(os.environ), system_dir=SYSTEM)) <= (
        set(GATE_ENVIRONMENT_INHERITED) | constructed)
    assert not constructed & set(GATE_ENVIRONMENT_INHERITED)
    assert not any("KEY" in name or "TOKEN" in name or "FORGE" in name.upper()
                   or name.upper().endswith("HOME") for name in GATE_ENVIRONMENT_INHERITED)


def test_powershell_is_named_by_the_system_directory_never_by_path_or_systemroot(
        tmp_path, monkeypatch, script, seams):
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("SystemRoot", str(tmp_path))
    (tmp_path / "powershell.exe").write_bytes(b"")
    result = provider_gate.launch_through_gate(
        _launch(script), (CLAUDE_EXE, "-p", "x y"), role="builder", goal="g",
        worker="Claude Code worker")
    [(argv, env, cwd)] = seams.calls
    assert argv[0] == POWERSHELL == result.command[0] and cwd == SYSTEM
    assert env["SystemRoot"] == "C:\\Windows" and str(tmp_path) not in env["PATH"]


def test_the_public_entry_passes_the_modules_own_defaults(monkeypatch):
    """Nothing a caller passes replaces the input check, the system
    directory, the script read, the runner or the environment."""
    seen: dict = {}
    monkeypatch.setattr(provider_gate, "_launch", lambda *args, **kwargs: seen.update(kwargs))
    provider_gate.launch_through_gate(_launch(), (CLAUDE_EXE,), role="r", goal="g", worker="w")
    assert seen["system_directory"] is provider_gate._system_directory
    assert seen["input_is_pipe"] is provider_gate._input_is_pipe
    assert seen["read_script"] is provider_gate._read_script
    assert seen["runner"] is provider_gate._run_with_standard_input
    assert seen["environ"] is os.environ
    assert set(inspect.signature(provider_gate.launch_through_gate).parameters) == {
        "launch", "command", "role", "goal", "worker"}


def test_the_gate_gets_forges_standard_input_with_no_capture_and_no_timeout(monkeypatch):
    """Killing the gate mid-cycle would leave its cycle open, so no timeout is
    set; its output streams are Forge's and nothing is captured; and its
    standard input is Forge's descriptor 0, handed on unread."""
    calls: list[tuple[tuple, dict]] = []

    def fake_run(*args, **kwargs):
        calls.append((args, kwargs))
        return subprocess.CompletedProcess(args[0], 20)
    monkeypatch.setattr(subprocess, "run", fake_run)
    assert provider_gate._run_with_standard_input(("ps",), {"A": "b"}, "C:\\sys") == 20
    assert calls == [((("ps",),), {"env": {"A": "b"}, "cwd": "C:\\sys", "stdin": 0,
                                   "check": False})]


# ---------------------------------------------------------------------------
# The exit-code mapping, and the hold
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("code, meaning", [
    (0, "holds the cycle"), (10, "refused before opening a cycle"),
    (20, "failed with its cycle open"),
    (TIMEOUT_RETURNCODE, "not one of the gate's exit codes"),
    (UNAVAILABLE_RETURNCODE, "not one of the gate's exit codes"),
    (255, "not one of the gate's exit codes"),
    (-1, "not one of the gate's exit codes"),
], ids=["completed", "refused", "failed", "timeout-sentinel", "unavailable-sentinel",
        "unknown", "negative"])
def test_every_gate_exit_code_is_a_failed_worker_run_classified_error(code, meaning, tmp_path,
                                                                      monkeypatch, script,
                                                                      seams):
    """No provider output reaches the workspace through the gate, so not even
    exit 0 is a successful worker run. The gate's status is named in the
    output and never passed through as the returncode: a status of 124 or 127
    would otherwise read as a timeout or an absent executable. Every one is
    `error`, through the Provider Contract's unchanged mapping."""
    seams.returncode = code
    monkeypatch.setattr(CodexWorker, "available", lambda self: True)
    result = _run_gate(CodexWorker(CODEX_EXE, launch=_launch(script, CODEX_EXE, "codex")),
                       tmp_path)
    assert result.success is False
    assert result.returncode == provider_gate.GATE_RAN_RETURNCODE
    assert meaning in result.output and f"The gate exited {code}:" in result.output
    assert result.session_id is None
    assert classify_result(result.success, result.returncode) == "error"
    assert result_from_worker("codex", result).failure_class == "error"


class _CommandLineTooLong(FileNotFoundError):
    """CPython's spelling of Windows error 206: a FileNotFoundError that is
    not an absent file."""

    winerror = 206


@pytest.mark.parametrize("raised, returncode, words", [
    (FileNotFoundError(2, "No such file"), UNAVAILABLE_RETURNCODE, "reports it not found"),
    (_CommandLineTooLong(2, "The filename or extension is too long"),
     provider_gate.REFUSED_BEFORE_START_RETURNCODE, "refused to start"),
    (PermissionError(13, "Access is denied"), provider_gate.REFUSED_BEFORE_START_RETURNCODE,
     "refused to start"),
], ids=["absent", "winerror-206", "permission"])
def test_a_start_failure_is_unavailable_only_when_powershell_is_not_found(
        raised, returncode, words, tmp_path, script, seams, monkeypatch):
    def cannot(argv, env, cwd):
        raise raised
    monkeypatch.setattr(provider_gate, "_run_with_standard_input", cannot)
    result = provider_gate.launch_through_gate(
        _launch(script), (CLAUDE_EXE, "-p", "x y"), role="builder", goal="g",
        worker="Claude Code worker")
    assert result.returncode == returncode and not result.success
    assert words in result.output and str(raised) in result.output
    expected = "unavailable" if returncode == UNAVAILABLE_RETURNCODE else "error"
    assert classify_result(result.success, result.returncode) == expected
    assert provider_gate.NOT_STARTED_RETURNCODE == UNAVAILABLE_RETURNCODE


def test_the_length_preflight_counts_utf16_code_units(tmp_path, monkeypatch, script, seams):
    """`CreateProcessW` bounds the line at 32767 UTF-16 code units, and the
    preflight counts exactly that: a character outside the Basic Multilingual
    Plane is two units, so 8000 emoji make a line 8000 units longer than 8000
    letters, and an ASCII line is as many units as characters."""
    _no_process(monkeypatch)
    letters = build_gate_argv(_launch(script), ("-p", "x" * 8000), system_dir=SYSTEM)
    emoji = build_gate_argv(_launch(script), ("-p", "\U0001F600" * 8000), system_dir=SYSTEM)
    units = provider_gate._command_line_units
    assert units(emoji) - units(letters) == 8000
    assert units(letters) == len(subprocess.list2cmdline(letters)) + 1
    longer = ("-p", "x" * 33000)
    assert provider_gate._command_line_units(
        build_gate_argv(_launch(script), longer, system_dir=SYSTEM)) > provider_gate.WINDOWS_COMMAND_LINE_LIMIT
    result = provider_gate.launch_through_gate(
        _launch(script), (CLAUDE_EXE, *longer), role="builder", goal="g",
        worker="Claude Code worker")
    _refused(result)
    assert "UTF-16 code units" in result.output and seams.calls == []


def test_the_script_hold_lasts_through_the_run_and_is_released_on_every_path(monkeypatch):
    events: list[str] = []
    pinned = hashlib.sha256(b"pinned").hexdigest()
    monkeypatch.setattr(provider_gate, "PINNED_RUN_ACT_SHA256", pinned)

    def reader(data):
        return lambda path: (events.append("read") or data, lambda: events.append("released"))

    def runner(argv, env, cwd):
        events.append("run")
        return 0

    for data, expected in ((b"pinned", ["read", "run", "released"]),
                           (b"other", ["read", "released"])):
        events.clear()
        provider_gate._launch(
            _launch(), (CLAUDE_EXE, "-p", "x y"), role="r", goal="g", worker="w",
            system_directory=lambda: SYSTEM, input_is_pipe=lambda: True,
            read_script=reader(data), runner=runner, environ={})
        assert events == expected

    def failing(argv, env, cwd):
        raise OSError("no")
    events.clear()
    provider_gate._launch(
        _launch(), (CLAUDE_EXE, "-p", "x y"), role="r", goal="g", worker="w",
        system_directory=lambda: SYSTEM, input_is_pipe=lambda: True,
        read_script=reader(b"pinned"), runner=failing, environ={})
    assert events == ["read", "released"]


def test_the_refusal_and_limit_values_are_the_workers_own():
    assert (provider_gate.REFUSED_BEFORE_START_RETURNCODE
            == claude_worker.MALFORMED_INVOCATION_RETURNCODE
            == codex_worker.MALFORMED_INVOCATION_RETURNCODE)
    assert provider_gate.REFUSED_BEFORE_START_RETURNCODE not in provider_gate.GATE_EXIT_MEANINGS
    assert (provider_gate.WINDOWS_COMMAND_LINE_LIMIT == claude_worker.WINDOWS_COMMAND_LINE_LIMIT
            == codex_worker.WINDOWS_COMMAND_LINE_LIMIT)
    assert sorted(provider_gate.GATE_EXIT_MEANINGS) == [0, 10, 20]


# ---------------------------------------------------------------------------
# Eligibility is unchanged in both modes
# ---------------------------------------------------------------------------

def test_eligibility_is_the_contracts_table_in_both_modes(tmp_path, monkeypatch, script, seams):
    """The decision reads its own table and nothing about how a worker starts
    its provider; this module reads and names none of it."""
    cases = [(provider, platform) for provider, rows in PROVIDER_CONFINEMENT.items()
             for platform in (*rows, "linux")]
    assert len(cases) >= 4

    def decide():
        return [dataclasses.asdict(governed_build_eligibility(p, q)) for p, q in cases]
    before = decide()
    for worker_class, exe, role in ((ClaudeCodeWorker, CLAUDE_EXE, "claude"),
                                    (CodexWorker, CODEX_EXE, "codex")):
        monkeypatch.setattr(worker_class, "available", lambda self: True)
        _run_gate(worker_class(exe, launch=_launch(script, exe, role)), tmp_path)
    assert decide() == before and len(seams.calls) == 2
    assert "launch" not in inspect.signature(governed_build_eligibility).parameters
    tree = ast.parse(Path(provider_gate.__file__).read_text(encoding="utf-8"))
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    names |= {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    imported = {alias.name for node in ast.walk(tree)
                if isinstance(node, (ast.Import, ast.ImportFrom)) for alias in node.names}
    assert not any("eligib" in name.lower() or "confinement" in name.lower()
                   for name in names | imported)
    assert "provider_contract" not in imported


# ---------------------------------------------------------------------------
# Windows: the transport through a real powershell.exe, the input and the hold
# ---------------------------------------------------------------------------

#: A stand-in with the gate's parameter NAMES and nothing else of it. It starts
#: nothing; it reports what each parameter received, and what its standard
#: input carried (to its end, at most 4096 bytes), each as base64.
STUB = """[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Action,
    [Parameter(Mandatory = $true)][string]$AuthorizedSha256,
    [string]$Role = '',
    [string]$CycleId = '',
    [string]$ProviderExe = '',
    [string[]]$ProviderArgs = @(),
    [switch]$NoCredential,
    [string]$Step7Result = '',
    [string]$Confirmation = ''
)
$ErrorActionPreference = 'Stop'
function B64([string]$s) { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($s)) }
foreach ($n in 'Action', 'AuthorizedSha256', 'Role', 'CycleId', 'ProviderExe', 'Step7Result', 'Confirmation') {
    [Console]::Out.WriteLine($n + '=' + (B64 (Get-Variable -Name $n -ValueOnly)))
}
[Console]::Out.WriteLine('ProviderArgs=' + ((@($ProviderArgs) | ForEach-Object { B64 $_ }) -join ','))
[Console]::Out.WriteLine('ProviderArgsCount=' + [string]@($ProviderArgs).Count)
[Console]::Out.WriteLine('NoCredential=' + [string][bool]$NoCredential)
[Console]::Out.WriteLine('Unbound=' + [string]@($args).Count)
$in = [Console]::OpenStandardInput(); $buf = New-Object byte[] 4096; $got = 0
while ($got -lt 4096) { $r = $in.Read($buf, $got, 4096 - $got); if ($r -le 0) { break }; $got += $r }
[Console]::Out.WriteLine('Input=' + [Convert]::ToBase64String($buf, 0, $got))
exit 0
"""

#: Prompts as Forge composes them, the characters a command line mangles, and
#: the shapes a command line misreads.
TRANSPORT_CASES = {
    "claude-prompt": ("-p", "You are the builder worker in Nornyx Forge. Execute only this "
                      "bounded goal:\nbuild it\n\nRead CLAUDE.md.", "--output-format", "json",
                      "--max-turns", "30", "--allowedTools", "Read,Write"),
    "quotes": ("-p", 'say "hi" then \\"bye\\" and \\\\ end\\', "--allowedTools", 'Read,"Write"'),
    "single-quotes": ("'", "''", "'''", "\u2018", "\u2019", "\u201a", "\u201b",
                      "a'\u2018b\u201a\u201bc", "it's \u2018fine\u2019", "'x'"),
    "trailing-backslash": ("-p", "C:\\path\\", "x"),
    "newlines": ("-p", "a\r\nb\nc\rd"),
    "trailing-whitespace": ("-p", "goal ends\n", "x\r", "y\x0b", "z\x0c", "w\x85", "v\xa0",
                            "u\u2028", "t\u2029", "s\u2003", "r\u3000", "q "),
    "whitespace-only": (" ", "\t", "\n", "\u3000"),
    "leading-whitespace": ("\nexec", "x"), "leading-ideographic-space": ("\u3000exec", "x"),
    "non-ascii": ("-p", "caf\u00e9 \u2019q\u201d \u05d0 \U0001F600 \u4e2d \u00fc"),
    "parameter-names": ("-NoCredential", "-Action", "Release", "-", "--", "\u2013x", "\u2014x",
                        "\u2015x", '-p"x"', "-Role", "x"),
    "empty-argument": ("-p", "", "x"), "only-empty": ("",), "none": (),
    "powershell-syntax": ("-p", "it's 'q' $env:PATH `n $(whoami) ; & | < > @x {a} [b]", "`", "``'"),
    "cmd-syntax": ("-p", "%PATH% ^ ! # ,"),
    "controls": ("-p", "a\tb", "c\x01d\x1fe\x7f"),
    "codex-shape": ("exec", "--json", "--cd", "C:\\work space\\p", "--skip-git-repo-check",
                    "--sandbox", "workspace-write", "--color", "never", 'You are\n"x"'),
    "long": ("-p", "word " * 1600),
    "double-quotes-and-backslashes": ('"', '""', "\\", '\\"', '\\\\"', "a\\", "\u201c",
                                      "\u201d", "\u201e", "\"\u201c x \u201d\"",
                                      '\\" ; calc ; "', "'\"'", "\"'", "a b\\", "\\\\",
                                      "x\\\\"),
    "contract-ceiling-emoji": ("-p", "\U0001F600" * 8000),
    "contract-ceiling-quotes": ("-p", "'\"" * 4000),
    "contract-ceiling-backslash-quote": ("-p", '\\"' * 4000),
}


def _stub(tmp_path: Path) -> Path:
    path = tmp_path / "stub gate \u00fc '\u2019" / "stub-gate.ps1"
    path.parent.mkdir()
    path.write_text(STUB, encoding="ascii", newline="\r\n")
    return path


def _received(stdout: bytes) -> dict:
    values: dict = {}
    for line in stdout.decode("ascii").splitlines():
        name, _, value = line.partition("=")
        if name in ("NoCredential", "Unbound", "ProviderArgsCount"):
            values[name] = value
        elif name == "ProviderArgs":
            values[name] = [base64.b64decode(item).decode("utf-8")
                            for item in value.split(",")] if value else []
        elif name == "Input":
            values[name] = base64.b64decode(value)
        else:
            values[name] = base64.b64decode(value).decode("utf-8")
    if values.get("ProviderArgsCount") == "1" and values.get("ProviderArgs") == []:
        values["ProviderArgs"] = [""]
    return values


def _powershell(argv: tuple[str, ...]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, timeout=120, check=False,  # noqa: S603
                          stdin=subprocess.DEVNULL)


@windows_only
def test_the_vector_reaches_a_powershell_parameter_block_unchanged(tmp_path):
    """TRANSPORT ONLY: each case's arguments arrive as the -ProviderArgs array,
    element for element, and every other parameter as sent, through the real
    Windows PowerShell 5.1 at the system directory's path, with no switch bound
    and nothing left over. The stub's path holds quotes and non-ASCII."""
    stub = _stub(tmp_path)
    system = provider_gate._system_directory()
    launch = _launch(stub, "C:\\Provider Zone\\claude\\claude.exe", "claude")
    for name, args in TRANSPORT_CASES.items():
        argv = build_gate_argv(launch, args, system_dir=system)
        assert provider_gate._argv_problem(argv) is None, name
        done = _powershell(argv)
        assert done.returncode == 0, (name, done.stderr.decode("utf-8", "replace"))
        got = _received(done.stdout)
        assert got == {
            "Action": "Run", "AuthorizedSha256": REVIEWED_RUN_ACT_SHA256, "Role": "claude",
            "CycleId": "", "ProviderExe": "C:\\Provider Zone\\claude\\claude.exe",
            "ProviderArgs": list(args), "ProviderArgsCount": str(len(args)), "Step7Result": "",
            "Confirmation": "", "NoCredential": "False", "Unbound": "0", "Input": b""}, name


@windows_only
def test_a_powershell_file_vector_cannot_carry_an_argument_array(tmp_path):
    """Why the vector is a command, measured: through `-File`, values
    after -ProviderArgs are bound to the next positional parameters, and a
    comma list arrives as one string."""
    stub = _stub(tmp_path)
    system = provider_gate._system_directory()
    file_vector = (str(PureWindowsPath(system, "WindowsPowerShell", "v1.0", "powershell.exe")),
                   "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(stub), "-Action", "Run",
                   "-AuthorizedSha256", "x", "-ProviderArgs")
    spread = _received(_powershell((*file_vector, "a", "b", "c")).stdout)
    assert spread["ProviderArgs"] == ["a"] and (spread["Role"], spread["CycleId"]) == ("b", "c")
    joined = _received(_powershell((*file_vector, "a,b")).stdout)
    assert joined["ProviderArgs"] == ["a,b"]


@windows_only
@pytest.mark.parametrize("policy", ["AllSigned", "Restricted"])
def test_a_script_powershell_refuses_to_run_never_reads_as_exit_zero(policy, tmp_path):
    """The command stops on the first error and exits with the script's own
    status, so a script PowerShell will not run -- here an unsigned one under
    a policy that refuses it -- exits 1, which is none of the gate's codes."""
    stub = _stub(tmp_path)
    argv = build_gate_argv(_launch(stub, policy=policy), ("-p", "x"),
                           system_dir=provider_gate._system_directory())
    done = _powershell(argv)
    assert done.returncode == 1 and "ProviderArgs=" not in done.stdout.decode("ascii", "replace")
    assert done.returncode not in provider_gate.GATE_EXIT_MEANINGS


@windows_only
def test_the_held_script_refuses_writers_while_powershell_still_reads_it(tmp_path,
                                                                         monkeypatch):
    stub = _stub(tmp_path)
    data, release = provider_gate._read_script(str(stub))
    try:
        assert data == stub.read_bytes()
        with pytest.raises(PermissionError):
            stub.open("ab")
        with pytest.raises(PermissionError):
            os.replace(stub, stub.with_name("moved.ps1"))
        with pytest.raises(PermissionError):
            stub.unlink()
        monkeypatch.setattr(provider_gate, "PINNED_RUN_ACT_SHA256",
                            hashlib.sha256(data).hexdigest())
        argv = build_gate_argv(_launch(stub), ("-p", "held"),
                               system_dir=provider_gate._system_directory())
        done = _powershell(argv)
        assert done.returncode == 0 and _received(done.stdout)["ProviderArgs"] == ["-p", "held"]
    finally:
        release()
    with stub.open("ab") as handle:
        handle.write(b"\r\n")


@windows_only
def test_the_whole_gate_path_runs_the_stub_through_each_worker(tmp_path, monkeypatch):
    """The real system directory, the real held read and the real vector,
    through both workers; only the input check and the runner's streams are
    replaced, because the test process's own input is not the gate's."""
    stub = _stub(tmp_path)
    monkeypatch.setattr(provider_gate, "PINNED_RUN_ACT_SHA256",
                        hashlib.sha256(stub.read_bytes()).hexdigest())
    monkeypatch.setattr(provider_gate, "_input_is_pipe", lambda: True)
    received: list[dict] = []

    def capture(argv, env, cwd):
        done = subprocess.run(argv, env=env, cwd=cwd, capture_output=True,  # noqa: S603
                              timeout=120, check=False, stdin=subprocess.DEVNULL)
        received.append(_received(done.stdout))
        return done.returncode
    monkeypatch.setattr(provider_gate, "_run_with_standard_input", capture)
    for worker_class, exe, role in ((ClaudeCodeWorker, CLAUDE_EXE, "claude"),
                                    (CodexWorker, CODEX_EXE, "codex")):
        monkeypatch.setattr(worker_class, "available", lambda self: True)
        direct = _direct_command(monkeypatch, worker_class(exe), tmp_path)
        result = _run_gate(worker_class(exe, launch=_launch(stub, exe, role)), tmp_path)
        assert result.returncode == provider_gate.GATE_RAN_RETURNCODE and not result.success
        assert "The gate exited 0:" in result.output
        assert received[-1]["ProviderArgs"] == list(direct[1:])
        assert received[-1]["Role"] == role and received[-1]["NoCredential"] == "False"


_CHILD = """import sys
sys.path.insert(0, sys.argv[1])
from nornyx_forge import provider_gate
print("pipe", provider_gate._input_is_pipe(), flush=True)
if len(sys.argv) > 2:
    argv = provider_gate.build_gate_argv(
        provider_gate.GateLaunch(sys.argv[2], "C:\\\\p\\\\x.exe", "claude", "Bypass"), ("-p", "x"),
        system_dir=provider_gate._system_directory())
    sys.exit(provider_gate._run_with_standard_input(argv, None, provider_gate._system_directory()))
"""


def _child(stdin, *extra: str, data: bytes | None = None) -> subprocess.CompletedProcess:
    """A Python process running `_CHILD`; with `data`, its input is a pipe
    carrying those bytes, closed after them."""
    feed = {"input": data} if data is not None else {"stdin": stdin}
    return subprocess.run([sys.executable, "-c", _CHILD, str(ROOT / "src"), *extra],  # noqa: S603
                          capture_output=True, timeout=120, check=False, **feed)


@windows_only
def test_the_input_check_accepts_only_a_pipe(tmp_path):
    """`GetFileType` on the standard input handle: a pipe passes; the NUL
    device and a file are refused. (A console is a character device, as the
    NUL device is; a CI job has none to offer.)"""
    assert _child(None, data=b"").stdout.decode().split() == ["pipe", "True"]
    assert _child(subprocess.DEVNULL).stdout.decode().split() == ["pipe", "False"]
    held = tmp_path / "input.txt"
    held.write_bytes(b"line\n")
    with held.open("rb") as handle:
        assert _child(handle).stdout.decode().split() == ["pipe", "False"]


@windows_only
def test_the_gate_reads_forges_standard_input_and_forge_reads_none_of_it(tmp_path):
    """A process given a pipe starts the stub through the module's own runner:
    the stub reads every byte written to that pipe, in order, so Forge read
    none of it first; and nothing is captured, so the stub's lines reach the
    process's own output."""
    stub = _stub(tmp_path)
    line = b"a-run-credential-line \xe2\x80\x99 with bytes\r\n"
    done = _child(None, str(stub), data=line)
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")
    out = done.stdout.split(b"\n", 1)
    assert out[0].strip() == b"pipe True"
    got = _received(out[1])
    assert got["Input"] == line and got["ProviderArgs"] == ["-p", "x"]


@windows_only
def test_the_system_directory_is_the_operating_systems_not_the_environments(monkeypatch,
                                                                            tmp_path):
    before = provider_gate._system_directory()
    monkeypatch.setenv("SystemRoot", str(tmp_path))
    monkeypatch.setenv("windir", str(tmp_path))
    assert provider_gate._system_directory() == before
    assert Path(before, "WindowsPowerShell", "v1.0", "powershell.exe").is_file()
