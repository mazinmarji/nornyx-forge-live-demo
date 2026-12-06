"""The pinned public Codex package under the executor contract, on Windows.

Every platform: the pins, and placing a package -- a wrong archive refused
before anything is unpacked, a member that would leave the tree refused,
a placed file checked against its own digest -- on synthetic archives.

Windows, on a GitHub-hosted runner whose job placed the pinned package and
sets NORNYX_FORGE_CODEX_PACKAGE (`tests.codex_package.refusal`): the placed
files are the pinned bytes; and, as a temporary account with the batch logon
right alone (`tests.windows_temporary_account`), Codex reports its version
in both forms, started by the launch platform from a plan `plan_codex` made,
with EXACTLY the contract's environment -- `CODEX_ENVIRONMENT_NAMES` and
nothing else -- in its own private station. No credential is made, held or
passed, and no model is reached: `--version` is answered before anything
else runs.
"""

from __future__ import annotations

import dataclasses
import hashlib
import io
import json
import os
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

from nornyx_forge.executor_codex import CODEX_ENVIRONMENT_NAMES, plan_codex
from nornyx_forge.executor_contract import load_contract
from nornyx_forge.executor_launch import Secret, windows_command_line
from nornyx_forge.executor_launcher import launch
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


# --- Windows, as a temporary account ----------------------------------------------

def _refusal() -> str | None:
    return codex_package.refusal() or account_refusal()


def _grant(path: Path, sid: str, rights: str) -> None:
    subprocess.run(["icacls", str(path), "/grant", f"*{sid}:(OI)(CI){rights}"], check=True,
                   capture_output=True)


def _version(tmp_path: Path, form: str) -> dict:
    """Codex's `--version`, in `form`, as a temporary account, from a plan
    `plan_codex` made: the record and what it printed."""
    root = codex_package.tree()
    node = shutil.which("node")
    assert node, "the hosted runner has Node"
    node = str(Path(node).resolve())
    workspace, home, profile = (tmp_path / n for n in ("ws", "home", "profile"))
    for d in (workspace, home, profile, home / "tmp"):
        d.mkdir()
    with temporary_account() as account:
        _grant(tmp_path, account.sid, "F")
        _grant(root, account.sid, "RX")
        doc = _codex_document()
        doc["desktop_policy"] = "private_station"
        doc["environment"]["names"] = list(CODEX_ENVIRONMENT_NAMES)
        for p in doc["principals"]:
            if p["id"] == "runner":
                p["sid"] = account.sid
        paths = {"provider": (str(root / EXECUTABLE), FILES[EXECUTABLE]),
                 "bootstrap": (str(root / BOOTSTRAP), FILES[BOOTSTRAP]),
                 "node": (node, hashlib.sha256(Path(node).read_bytes()).hexdigest()),
                 "workspace": (str(workspace), None), "run_home": (str(home), None),
                 "home_in_workspace": (str(workspace / "home"), None)}
        for o in doc["objects"]:
            if o["id"] in paths:
                o["path"], digest = paths[o["id"]]
                if digest is not None:
                    o["sha256"] = digest
        system_root = os.environ.get("SystemRoot", "C:\\Windows")
        environment = {"PATH": f"{system_root}\\System32;{system_root}",
                       "ProgramData": os.environ.get("ProgramData", "C:\\ProgramData"),
                       "SystemRoot": system_root, "SystemDrive": system_root[:2],
                       "TEMP": str(home / "tmp"), "TMP": str(home / "tmp"),
                       "USERPROFILE": str(profile)}
        image, bootstrap = ("provider", None) if form == "binary" else ("node", "bootstrap")
        plan = plan_codex(load_contract(doc), run_id=f"codex-{form}", runner="runner",
                          image=image, bootstrap=bootstrap, workspace="workspace",
                          home="run_home", sandbox="read-only", prompt="unused",
                          environment=environment, timeout_seconds=300)
        assert plan.arguments[plan.arguments.index("--cd") + 1] == str(workspace)
        assert dict(plan.environment)["CODEX_HOME"] == str(home)
        assert sorted(n for n, _ in plan.environment) == sorted(CODEX_ENVIRONMENT_NAMES)
        arguments = (*plan.arguments[:1 if bootstrap else 0], "--version")
        plan = dataclasses.replace(plan, arguments=arguments,
                                   command_line=windows_command_line(
                                       (plan.executable, *arguments)))
        record = launch(plan, account=account.name, password=Secret(account.password),
                        platform=_platform())
        text = json.dumps(record.as_document())
        assert account.password not in text
    return {"outcome": record.outcome.value, "exit_code": record.exit_code,
            "problems": list(record.problems), "teardown_complete": record.teardown_complete,
            "failed_step": next((s.as_document() for s in record.steps if not s.ok), None),
            "stdout": (record.stdout or b"").decode("utf-8", "replace")[-2000:],
            "stderr": (record.stderr or b"").decode("utf-8", "replace")[-2000:]}


def _platform():
    from nornyx_forge.executor_windows_launch import WindowsLaunchPlatform  # noqa: PLC0415

    return WindowsLaunchPlatform()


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
