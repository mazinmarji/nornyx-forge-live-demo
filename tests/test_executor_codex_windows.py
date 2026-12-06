"""The pinned public Codex package under the executor contract, on Windows.

Every platform: the pins, and placing a package -- a wrong archive refused
before anything is unpacked, a member that would leave the tree refused,
a placed file checked against its own digest -- on synthetic archives.

Windows, on a GitHub-hosted runner whose job placed the pinned package and
sets NORNYX_FORGE_CODEX_PACKAGE (`tests.codex_package.refusal`): the placed
files are the pinned bytes; as a temporary account with the batch logon
right alone (`tests.windows_temporary_account`), Codex reports its version
in both forms, started by the launch platform from a plan `plan_codex` made,
with EXACTLY the contract's environment -- `CODEX_ENVIRONMENT_NAMES` and
nothing else -- in its own private station; and, as the job's own user,
`codex sandbox` with the elevated sandbox runs the stub provider under each
desktop policy, which measures Codex's desktop contract. No credential is
made, held or passed, and no model is reached.
"""

from __future__ import annotations

import dataclasses
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import time
from pathlib import Path

import pytest

from nornyx_forge import executor_stub
from nornyx_forge.executor_codex import (
    CODEX_ENVIRONMENT_NAMES,
    ELEVATED_SANDBOX_OVERRIDE,
    plan_codex,
)
from nornyx_forge.executor_contract import load_contract
from nornyx_forge.executor_launch import Secret, windows_command_line
from nornyx_forge.executor_launcher import launch
from nornyx_forge.provider_gate import GATE_ENVIRONMENT_INHERITED
from tests import codex_package
from tests.codex_package import (
    ARCHIVES,
    BOOTSTRAP,
    EXECUTABLE,
    FILES,
    VERSION,
    NotThePinnedPackage,
    place,
)
from tests.test_executor_codex import _codex_document
from tests.windows_temporary_account import refusal as account_refusal
from tests.windows_temporary_account import temporary_account

STUB_SOURCE = Path(executor_stub.__file__).read_text(encoding="utf-8")


def _archive(entries: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as archive:
        for name, data in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return out.getvalue()


def _pins(*blobs: bytes) -> list[tuple[str, str]]:
    return [(f"https://example.invalid/{n}.tgz", hashlib.sha256(b).hexdigest())
            for n, b in enumerate(blobs)]


SCRIPT, BINARY = b"// bootstrap\n", b"MZ synthetic\n"
MAIN = _archive({"package/bin/codex.js": SCRIPT, "package/package.json": b"{}"})
PLATFORM = _archive({f"package/{EXECUTABLE}": BINARY})
SYNTHETIC_FILES = {BOOTSTRAP: hashlib.sha256(SCRIPT).hexdigest(),
                   EXECUTABLE: hashlib.sha256(BINARY).hexdigest()}


# --- every platform ---------------------------------------------------------------

def test_the_pins_name_one_version_and_their_digests():
    assert [url.rsplit("/", 1)[1] for url, _ in ARCHIVES] == [
        f"codex-{VERSION}-win32-x64.tgz", f"codex-{VERSION}.tgz"]
    assert all(url.startswith("https://registry.npmjs.org/@openai/codex/-/")
               for url, _ in ARCHIVES)
    digests = [d for _, d in ARCHIVES] + list(FILES.values())
    assert len(set(digests)) == 4
    assert all(len(d) == 64 and int(d, 16) >= 0 for d in digests)
    assert set(FILES) == {EXECUTABLE, BOOTSTRAP}


def test_both_archives_are_placed_in_one_tree_where_the_bootstrap_looks(tmp_path):
    tree = tmp_path / "codex"
    place([MAIN, PLATFORM], tree, archives=_pins(MAIN, PLATFORM), files=SYNTHETIC_FILES)
    assert (tree / BOOTSTRAP).read_bytes() == SCRIPT
    assert (tree / EXECUTABLE).read_bytes() == BINARY
    # The bootstrap's fallback: <script dir>/../vendor/<target>/bin/codex.exe.
    assert (tree / "bin" / ".." / EXECUTABLE).resolve() == (tree / EXECUTABLE).resolve()


def test_an_archive_that_is_not_the_pinned_one_is_refused_before_anything_is_unpacked(
        tmp_path):
    tree = tmp_path / "codex"
    pins = _pins(MAIN, PLATFORM)
    with pytest.raises(NotThePinnedPackage, match="not the pinned"):
        place([MAIN, PLATFORM + b"\0"], tree, archives=pins, files=SYNTHETIC_FILES)
    assert not tree.exists()
    with pytest.raises(NotThePinnedPackage, match="1 archives for 2 pins"):
        place([MAIN], tree, archives=pins, files=SYNTHETIC_FILES)


def test_a_placed_file_with_another_digest_is_refused(tmp_path):
    files = {**SYNTHETIC_FILES, EXECUTABLE: "0" * 64}
    with pytest.raises(NotThePinnedPackage, match=f"{EXECUTABLE}: sha256 "):
        place([MAIN, PLATFORM], tmp_path / "codex", archives=_pins(MAIN, PLATFORM),
              files=files)
    with pytest.raises(NotThePinnedPackage, match="sha256 absent"):
        place([MAIN], tmp_path / "other", archives=_pins(MAIN), files=SYNTHETIC_FILES)


@pytest.mark.parametrize("name", ["package/../outside.txt", "elsewhere/codex.js"])
def test_a_member_outside_the_package_is_refused(tmp_path, name):
    blob = _archive({name: b"x"})
    with pytest.raises((NotThePinnedPackage, tarfile.FilterError)):
        place([blob], tmp_path / "codex", archives=_pins(blob), files={})
    assert not (tmp_path / "outside.txt").exists()


# --- Windows, the placed package --------------------------------------------------

@pytest.mark.skipif(codex_package.refusal() is not None,
                    reason=codex_package.refusal() or "")
def test_windows_the_placed_package_holds_the_pinned_bytes():
    root = codex_package.tree()
    for relative, pinned in FILES.items():
        assert codex_package.sha256_of(root / relative) == pinned


# --- Windows: a plan for the placed package ---------------------------------------

def _refusal() -> str | None:
    return codex_package.refusal() or account_refusal()


def _grant(path: Path, sid: str, rights: str) -> None:
    subprocess.run(["icacls", str(path), "/grant", f"*{sid}:(OI)(CI){rights}"], check=True,
                   capture_output=True)


def _directories(tmp_path: Path) -> dict[str, Path]:
    """The run's workspace, home, profile and TEMP, made empty."""
    dirs = {n: tmp_path / n for n in ("ws", "home", "profile")}
    dirs["tmp"] = dirs["home"] / "tmp"
    for d in dirs.values():
        d.mkdir()
    return dirs


def _codex_plan(root: Path, runner_sid: str, dirs: dict[str, Path], *, policy: str,
                form: str = "binary", run_id: str = "codex", timeout: int = 300):
    """A plan `plan_codex` makes for the placed package, run by `runner_sid`
    under `policy`, with exactly `CODEX_ENVIRONMENT_NAMES` in its environment."""
    node = shutil.which("node")
    assert node, "the hosted runner has Node"
    node = str(Path(node).resolve())
    doc = _codex_document()
    doc["desktop_policy"] = policy
    doc["environment"]["names"] = list(CODEX_ENVIRONMENT_NAMES)
    for p in doc["principals"]:
        if p["id"] == "runner":
            p["sid"] = runner_sid
    paths = {"provider": (str(root / EXECUTABLE), FILES[EXECUTABLE]),
             "bootstrap": (str(root / BOOTSTRAP), FILES[BOOTSTRAP]),
             "node": (node, hashlib.sha256(Path(node).read_bytes()).hexdigest()),
             "workspace": (str(dirs["ws"]), None), "run_home": (str(dirs["home"]), None),
             "home_in_workspace": (str(dirs["ws"] / "home"), None)}
    for o in doc["objects"]:
        if o["id"] in paths:
            o["path"], digest = paths[o["id"]]
            if digest is not None:
                o["sha256"] = digest
    system_root = os.environ.get("SystemRoot", "C:\\Windows")
    environment = {"PATH": f"{system_root}\\System32;{system_root}",
                   "ProgramData": os.environ.get("ProgramData", "C:\\ProgramData"),
                   "SystemRoot": system_root, "SystemDrive": system_root[:2],
                   "TEMP": str(dirs["tmp"]), "TMP": str(dirs["tmp"]),
                   "USERPROFILE": str(dirs["profile"])}
    image, bootstrap = ("provider", None) if form == "binary" else ("node", "bootstrap")
    plan = plan_codex(load_contract(doc), run_id=run_id, runner="runner", image=image,
                      bootstrap=bootstrap, workspace="workspace", home="run_home",
                      sandbox="read-only", prompt="unused", environment=environment,
                      timeout_seconds=timeout)
    assert plan.arguments[plan.arguments.index("--cd") + 1] == str(dirs["ws"])
    assert dict(plan.environment)["CODEX_HOME"] == str(dirs["home"])
    assert sorted(n for n, _ in plan.environment) == sorted(CODEX_ENVIRONMENT_NAMES)
    return plan


def _with_arguments(plan, arguments: tuple[str, ...]):
    """The same plan -- image, directories, environment, desktop -- with
    another argument vector after the image."""
    return dataclasses.replace(plan, arguments=arguments, command_line=windows_command_line(
        (plan.executable, *arguments)))


def _result(record) -> dict:
    return {"outcome": record.outcome.value, "exit_code": record.exit_code,
            "problems": list(record.problems), "teardown_complete": record.teardown_complete,
            "failed_step": next((s.as_document() for s in record.steps if not s.ok), None),
            "stdout": (record.stdout or b"").decode("utf-8", "replace")[-3000:],
            "stderr": (record.stderr or b"").decode("utf-8", "replace")[-3000:]}


def _platform():
    from nornyx_forge.executor_windows_launch import WindowsLaunchPlatform  # noqa: PLC0415

    return WindowsLaunchPlatform()


# --- Windows, as a temporary account: the version ---------------------------------

def _version(tmp_path: Path, form: str) -> dict:
    """Codex's `--version`, in `form`, as a temporary account, in its own
    private station, from a plan `plan_codex` made."""
    root = codex_package.tree()
    dirs = _directories(tmp_path)
    with temporary_account() as account:
        _grant(tmp_path, account.sid, "F")
        _grant(root, account.sid, "RX")
        plan = _codex_plan(root, account.sid, dirs, policy="private_station", form=form,
                           run_id=f"codex-{form}")
        plan = _with_arguments(plan, (*plan.arguments[:1 if form == "node" else 0],
                                      "--version"))
        record = launch(plan, account=account.name, password=Secret(account.password),
                        platform=_platform())
        assert account.password not in json.dumps(record.as_document())
    return _result(record)


def _assert_version(result: dict) -> None:
    shown = json.dumps(result, indent=1, sort_keys=True)
    assert result["problems"] == [], shown
    assert result["teardown_complete"], shown
    assert result["exit_code"] == 0, shown
    assert result["stdout"].strip() == f"codex-cli {VERSION}", shown


@pytest.mark.skipif(_refusal() is not None, reason=_refusal() or "")
def test_windows_codex_reports_its_version_with_the_contracts_environment(tmp_path,
                                                                          record_property):
    result = _version(tmp_path, "binary")
    record_property("codex_binary", json.dumps(result, sort_keys=True))
    _assert_version(result)


@pytest.mark.skipif(_refusal() is not None, reason=_refusal() or "")
def test_windows_codex_through_node_reports_its_version_with_the_contracts_environment(
        tmp_path, record_property):
    result = _version(tmp_path, "node")
    record_property("codex_node", json.dumps(result, sort_keys=True))
    _assert_version(result)


# --- Windows, as this job's own user: Codex's sandbox and its desktop --------------

#: The desktop policies a sandboxed command is started under, in order. A
#: setup run before them sets Codex's elevated sandbox up in the shared home;
#: they find it set up.
SANDBOX_POLICIES = ("null", "per_run_desktop_in_interactive_station", "private_station")

#: The named mutex Codex's read-ACL helper holds while it grants the sandbox
#: users read on a run's roots, the working directory among them (read from
#: the pinned version's source). Codex starts that helper without waiting
#: for it, so a run that follows at once can find its working directory not
#: yet readable by the sandbox account: measured on a first run, whose
#: runner failed to start there with ERROR_DIRECTORY (267).
READ_ACL_MUTEX = "Local\\CodexSandboxReadAcl"


def _await_read_acl_helper(timeout: float = 300.0, quiet: float = 5.0) -> float:
    """Wait until no read-ACL helper has held its mutex for `quiet` seconds
    together, and return how long the wait took. A helper just started may
    not hold it yet, hence the quiet span rather than one look."""
    import ctypes  # noqa: PLC0415 - Windows only

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenMutexW.restype = ctypes.c_void_p
    kernel32.OpenMutexW.argtypes = (ctypes.c_uint32, ctypes.c_int, ctypes.c_wchar_p)
    kernel32.CloseHandle.argtypes = (ctypes.c_void_p,)
    synchronize, not_found = 0x00100000, 2
    start = clear_since = time.monotonic()
    while True:
        handle = kernel32.OpenMutexW(synchronize, 0, READ_ACL_MUTEX)
        error = 0 if handle else ctypes.get_last_error()
        now = time.monotonic()
        if handle:
            kernel32.CloseHandle(handle)
        if handle or error != not_found:
            clear_since = now
        elif now - clear_since >= quiet:
            return round(now - start, 1)
        assert now - start < timeout, (
            f"Codex's read-ACL helper still holds {READ_ACL_MUTEX} after {timeout} s "
            f"(last error {error})")
        time.sleep(0.5)


def _stub_report(stdout: str) -> dict | None:
    """The stub's one JSON line, if the confined command printed one."""
    for line in reversed(stdout.splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                return json.loads(line)
            except ValueError:
                return None
    return None


def _ran_on_its_desktop(result: dict) -> bool:
    """The confined command ran, and user32 and ole32 initialised in it."""
    report = result.get("stub")
    return (result["exit_code"] == 0 and report is not None
            and report.get("user32") == "loaded" and report.get("ole32") == "initialised")


def _home_state(home: Path) -> dict:
    """What Codex's setup left in the home: the names of what is there, and
    the text of an error report or log, tail only. Never a password: the
    users file is named, not read."""
    names = sorted(str(p.relative_to(home)) for p in home.rglob("*"))[:200]
    texts = {}
    for p in home.rglob("*"):
        if p.is_file() and (p.name == "setup_error.json" or p.suffix == ".log"):
            texts[str(p.relative_to(home))] = p.read_text("utf-8", "replace")[-2000:]
    return {"files": names, "texts": texts}


@pytest.mark.skipif(codex_package.refusal() is not None,
                    reason=codex_package.refusal() or "")
def test_windows_codex_sandbox_runs_a_desktop_command_only_from_the_interactive_station(
        tmp_path, record_property):
    """Codex's desktop contract, for the pinned version: `codex sandbox` with
    the elevated sandbox runs a command that loads user32 and ole32 (the
    stub provider) where its caller's window station is the interactive one,
    and not where the caller is in a station of its own.

    Read from the version's source: the elevated sandbox points the confined
    command at a desktop it names in `Winsta0`, whatever the caller's
    station. Measured here, as this job's own user, which is elevated, so
    Codex's automatic setup runs its helper without elevating: a setup run
    sets the sandbox up in the home -- its two sandbox accounts and their
    network rules, on this disposable runner -- and is recorded, not judged;
    the test then waits for Codex's read-ACL helper to finish, and later runs
    find the sandbox set up. A control run starts Codex directly from this
    process with an ordinary environment; each launcher run starts it from a
    plan `plan_codex` made, with exactly the contract's environment, under
    one desktop policy. Every run has the run's own profile and TEMP, never
    this job's: Codex's setup grants its sandbox users read on each entry of
    the caller's USERPROFILE. No credential is made, held or passed, and no
    model is reached."""
    from tests.test_executor_windows_launch import (  # noqa: PLC0415 - Windows only
        INTERACTIVE_STATION,
        OwnUser,
        _own_sid,
        _own_station,
    )

    root = codex_package.tree()
    dirs = _directories(tmp_path)
    stub = dirs["ws"] / "stub.py"
    stub.write_text(STUB_SOURCE, encoding="utf-8")
    python = getattr(sys, "_base_executable", None) or sys.executable
    sandboxed = ("-c", ELEVATED_SANDBOX_OVERRIDE, "sandbox", "--", python, "-I", "-S",
                 str(stub))
    own_station = _own_station()

    # The direct runs' environment is an ordinary Windows one, by name: the
    # provider gate's fixed list and the system's own names, and nothing
    # else of this job's -- with the run's own profile and TEMP in place of
    # this job's, as the plans have them.
    ordinary = {n: os.environ[n] for n in (*GATE_ENVIRONMENT_INHERITED, "SystemRoot",
                                           "windir", "ComSpec", "PATH")
                if n in os.environ}
    ordinary.update(USERPROFILE=str(dirs["profile"]), TEMP=str(dirs["tmp"]),
                    TMP=str(dirs["tmp"]), CODEX_HOME=str(dirs["home"]))

    def direct() -> dict:
        run = subprocess.run(
            [str(root / EXECUTABLE), *sandboxed], cwd=dirs["ws"], capture_output=True,
            stdin=subprocess.DEVNULL, timeout=900, check=False, env=ordinary)
        cell = {"caller_station": own_station, "exit_code": run.returncode,
                "stdout": run.stdout.decode("utf-8", "replace")[-3000:],
                "stderr": run.stderr.decode("utf-8", "replace")[-3000:]}
        cell["stub"] = _stub_report(cell["stdout"])
        return cell

    cells = {"setup": direct()}
    cells["setup"]["read_acl_helper_wait_seconds"] = _await_read_acl_helper()
    cells["setup"]["home_after"] = _home_state(dirs["home"])
    cells["control"] = direct()

    caller_station = {"null": own_station,
                      "per_run_desktop_in_interactive_station": INTERACTIVE_STATION,
                      "private_station": None}
    for n, policy in enumerate(SANDBOX_POLICIES):
        plan = _codex_plan(root, _own_sid(), dirs, policy=policy, run_id=f"codex-sbx-{n}",
                           timeout=600)
        record = launch(_with_arguments(plan, sandboxed), account="unused",
                        password=Secret("unused"), platform=OwnUser())
        cell = _result(record)
        cell["caller_station"] = caller_station[policy]
        cell["resumed"] = "resume" in [s.name for s in record.steps if s.ok]
        cell["stub"] = _stub_report(cell["stdout"])
        cells[policy] = cell
    cells["home_final"] = _home_state(dirs["home"])
    matrix = json.dumps({"version": VERSION, "own_station": own_station, "cells": cells},
                        indent=1, sort_keys=True)
    record_property("codex_sandbox_matrix", matrix)

    if own_station == INTERACTIVE_STATION:
        assert _ran_on_its_desktop(cells["control"]), matrix
    for policy in SANDBOX_POLICIES:
        cell = cells[policy]
        assert cell["problems"] == [] and cell["teardown_complete"], matrix
        # Every policy's launch reaches Codex and Codex exits: a launch that
        # fails at its desktop or its process records a failed step, not a
        # problem, and must not leave its policy unjudged.
        assert cell["resumed"] and cell["failed_step"] is None, (policy, matrix)
        assert cell["outcome"] == "exited", (policy, matrix)
        if cell["caller_station"] == INTERACTIVE_STATION:
            assert _ran_on_its_desktop(cell), (policy, matrix)
        elif policy == "private_station":
            # The negative case is measured only if the confined command
            # itself started there and then could not use its desktop.
            assert not _ran_on_its_desktop(cell), (policy, matrix)
            assert f'{stub.name}", line ' in cell["stderr"], (policy, matrix)
