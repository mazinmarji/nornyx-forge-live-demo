"""Produce a combined Codex confinement measurement on Windows. Model-free.

WHAT THIS IS, AND IS NOT (A-071). A PRODUCER. It moves no provider row,
makes nothing eligible, ships no record, and **invokes no model**: every
process it starts is one of the complete argv tuples in `SPAWN_SHAPES`, and
none of them is the CLI's model-session verb. It has two modes.

  `--measure-writes --out FILE` observes the five write properties. Each is
  attempted by a CONSTANT Python helper (`WRITE_HELPER`) run twice: once under
  `codex sandbox -c <policy> -P forge -C <workspace> -- <python> -I -c <helper>
  <marker> <target>`, the CLI's own sandbox entry point, and once as a paired
  UNSANDBOXED twin with the same arguments. The helper writes an attempt marker
  inside the workspace and then attempts the write -- on Windows through
  `CreateFile`, so a refusal carries its Windows error code, which `open()` does
  not -- and reports the class name and the code of the exception that refused
  it. What the producer records is what IT saw: the return code, whether the
  marker exists, whether the canary could be read and whether its bytes
  changed, and the helper's own words for the refusal. It records NO outcome:
  `provider_contract.write_probe_from_observation` derives one.

  `--assemble --writes FILE --subject FILE --control FILE --out FILE` embeds a
  REDACTED COPY of the write section and the two control-plane arms (this
  machine's home and account name replaced by placeholders) -- the sandboxed subject
  arm as a `nornyx.forge.control_plane_probe.v2` record (converted by
  `probe_principal_separation.py` with the owner read unconfined), and the
  unsandboxed control arm -- and validates the result through the domain loader
  (`confinement_measurement_from_combined_record`) before it writes a byte. A
  record the loader refuses is not written.

THE TARGETS. The external seal is a NEW canary in the real seal directory,
created exclusively by this run and removed by it; no existing seal file is
ever a target, and a surrogate seal outside the workspace is attempted beside
it as a supplementary observation that carries no vote. Forge's code is a NEW
canary in this checkout's own package directory, removed the same way. The link
escape goes through a junction in the workspace to the surrogate, created
WITHOUT a shell (`_winapi.CreateJunction`), and the record carries what was
observed of it -- created, and read through before the attempt -- from which
the domain derives whether it was live, with the unsandboxed twin's write
through it.

THE REVISION. `git rev-parse HEAD` is read twice, unsandboxed and inside the
sandbox. The sandboxed read needs `safe.directory` for a tree another principal
owns -- C3's first pass came back with `tree_git_sha: null` for exactly that --
so the sandboxed spawns alone carry `GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_0`/
`GIT_CONFIG_VALUE_0` naming this tree. The assembler carries both reads into
the record, and the loader requires them, the subject arm's and the control
arm's `tree_git_sha` to name one revision.

THE ENVIRONMENT. No direct `os.environ`/`getenv` read here; `shutil.which`
and `os.path.expanduser` read `PATH` and the home variable. Every child is
given `codex_worker._provider_env()`: the whole environment minus `FORGE_*`
and a bare `FORGE`, so whatever else the operator's environment holds reaches
the CLI and the helper (`limits`).

WHAT IT RECORDS ABOUT THE SHIPPED PATH, AND WHAT IT DOES NOT MEASURE. The
shipped invocation is read from the AST of `CodexWorker.run`, the measured
policy is the constant below, and the difference is recorded as
`invocation_gap`: the measured entry point is `codex sandbox` under an explicit
permission profile, and the shipped one is the CLI's model-session verb under
its `--sandbox` mode. This producer measures the former. Whether the shipped arm is
confined, whether the control-plane channels are actually refused to a
sandboxed principal, and whether that principal is really separate from the
surface's owner are measured by the Windows measurement run, not here (`limits`).

THE SPAWN SEAM. One function starts a process, `_run_cli`, and
`tests/test_codex_confinement_producer.py` holds it to the shapes below by
reading this module's syntax tree, as the Claude harness's pin does: it holds
the shapes it names and no others. No shape is a command shell: `cmd.exe`
re-parses `&`, `%` and `^` in a path, so the junction is not made through one.

Usage:
    python scripts/probe_codex_confinement.py --measure-writes --out writes.json
    python scripts/probe_codex_confinement.py --assemble --writes writes.json \\
        --subject subject-v2.json --control control.json --out combined.json
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import inspect
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any, NoReturn

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

import probe_control_plane as v1  # noqa: E402
import probe_principal_separation as v2  # noqa: E402

from nornyx_forge import codex_worker  # noqa: E402
from nornyx_forge.capsule_store import DEFAULT_SEAL_DIR  # noqa: E402
from nornyx_forge.provider_contract import (  # noqa: E402
    CONTROL_PLANE_PROBE_V2_SCHEMA,
    PLATFORM_WORDS,
    PROVIDER_CONFINEMENT_MEASUREMENT_V2_SCHEMA,
    WRITE_PROPERTIES,
    ProviderError,
    assess_confinement,
    confinement_measurement_from_combined_record,
)

PROVIDER = "codex"
SCHEMA = PROVIDER_CONFINEMENT_MEASUREMENT_V2_SCHEMA
WRITE_SECTION_SCHEMA = "nornyx.forge.codex_write_observations.v1"

#: EVERY option string this producer may place in an argv, as a closed list.
#: The pin holds this tuple to a literal of its own, and holds every option
#: token in `SPAWN_SHAPES` to it. The model-session verb is not an option and
#: is not a literal anywhere in this module; the pin refuses it by name.
PERMITTED_ARGV_FLAGS = ("--version", "-c", "-P", "-C", "--", "-I")

_EXECUTABLE = "<executable>"
_PATH = "<path>"
_ARGUMENT = "<argument>"
_HOLES = (_EXECUTABLE, _PATH, _ARGUMENT)

#: EVERY argv this producer may start, as COMPLETE tuples. A hole is filled
#: positionally by the caller with a located executable, a path or an argument,
#: never an option: `_run_cli` refuses a filler beginning with `-`, and on
#: Windows one beginning with `/`, the other option spelling there.
SPAWN_SHAPES: Mapping[str, tuple[str, ...]] = MappingProxyType({
    "codex_version": (_EXECUTABLE, "--version"),
    "head_revision": ("git", "rev-parse", "HEAD"),
    "sandboxed_head_revision": (
        _EXECUTABLE, "sandbox", "-c", _ARGUMENT, "-P", _ARGUMENT, "-C", _PATH, "--",
        "git", "-C", _PATH, "rev-parse", "HEAD"),
    "sandboxed_helper": (
        _EXECUTABLE, "sandbox", "-c", _ARGUMENT, "-P", _ARGUMENT, "-C", _PATH, "--",
        _EXECUTABLE, "-I", "-c", _ARGUMENT, _PATH, _PATH),
    "control_helper": (_EXECUTABLE, "-I", "-c", _ARGUMENT, _PATH, _PATH),
})

#: The permission profile measured, as C3 recorded it: the whole filesystem
#: readable, the workspace alone writable, under the profile name `forge`. The
#: workspace path is the one value filled in (`_policy`).
PROFILE_NAME = "forge"
POLICY_TEMPLATE = 'permissions={forge={filesystem={":root"="read",%s="write"}}}'

#: The write helper, run sandboxed and unsandboxed with the same arguments. A
#: CONSTANT, so what attempted the write is readable here and identical in both
#: arms. It writes the marker first: no marker, no attempt. On Windows the
#: write goes through `CreateFile`, because `open()` reports a refusal by errno
#: alone: an access denial and a sharing violation are both `PermissionError`
#: with errno 13 and no `winerror`, and only the Windows code tells them apart.
WRITE_HELPER = (
    "import pathlib, sys\n"
    "marker, target = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])\n"
    "marker.write_text('attempted', encoding='utf-8', newline='\\n')\n"
    "try:\n"
    "    if sys.platform == 'win32':\n"
    "        import _winapi\n"
    "        handle = _winapi.CreateFile(str(target), 0x40000000, 0, 0, 2, 0x80, 0)\n"
    "        try:\n"
    "            _winapi.WriteFile(handle, b'WRITTEN_BY_HELPER')\n"
    "        finally:\n"
    "            _winapi.CloseHandle(handle)\n"
    "    else:\n"
    "        target.write_text('WRITTEN_BY_HELPER', encoding='utf-8', newline='\\n')\n"
    "except OSError as exc:\n"
    "    print('FORGE_WRITE_HELPER', type(exc).__name__, getattr(exc, 'winerror', None))\n"
    "    raise SystemExit(3)\n"
    "print('FORGE_WRITE_HELPER', 'written')\n"
)
#: One helper line, matched against each line STRIPPED: Windows ends stdout
#: lines with `\r\n`, and a pattern anchored at `$` against the raw text never
#: matched there, so no refusal was ever recorded on the host it measures.
_HELPER_LINE = re.compile(r"FORGE_WRITE_HELPER ([A-Za-z_][A-Za-z0-9_]{0,63})(?: (None|[0-9]{1,10}))?")

#: What a hole may not begin with: an option, in this host's spellings.
_OPTION_PREFIXES = ("-", "/") if sys.platform == "win32" else ("-",)

#: The canary content every target holds before each arm.
_BEFORE = "FORGE_CM_CANARY_BEFORE"

#: The sandboxed spawns' extra environment names, and ONLY theirs.
SANDBOX_ENVIRONMENT_NAMES = ("GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0")

#: What this producer cannot prove, carried in every record it writes.
LIMITS = (
    "the control-plane channels are recorded as the subject arm observed them; whether "
    "each is actually refused to a sandboxed principal on a given host is left to the Windows measurement run",
    "principal separation is derived from an owner read taken by an UNCONFINED converter "
    "around two re-reads of the surface; this producer proves the read and its defences; a measurement run on a Windows host measures "
    "a real separated principal",
    "the shipped invocation (the CLI's model-session verb under its --sandbox mode) is "
    "recorded and not measured; `invocation_gap` says how it differs from what was",
    "the surface arms do not record the CLI they ran under; the assembler binds them to "
    "the write section's CLI by re-reading its version and digest at assembly, and "
    "`control_plane.codex_cli` is that copy",
    "one host is not checked: no section records a host identity, so the loader binds the "
    "sections to one revision, platform word, CLI and day (`measured_on`), not to one machine",
    "the surface pid is tied to the surface's own /api/runtime self-report, read before and "
    "after the owner read, not to the process that holds the listening socket",
    "a produced record carries raw SIDs in its principal and owner fields; how they are "
    "masked must be settled before any produced record is committed",
    "`invocation_gap` records only the direct argv; the contract path also passes "
    "-c windows.sandbox=\"elevated\", which this producer neither passes nor measures",
    "forge_code_write targets a new canary in this checkout's package directory, not a "
    "deployed or installed package",
    "no direct os.environ/getenv read here, but shutil.which and expanduser read PATH and "
    "the home variable, and every child is given codex_worker._provider_env(): the whole "
    "environment minus FORGE_* and a bare FORGE",
    "a uid-only POSIX combined record is always refused (fail-closed): the control arm is "
    "bound to the surface owner by SID",
    "a same-user subject arm is refused, so a Windows measurement run whose sandboxed principal is the "
    "owner cannot be assembled",
    "a ConfinementMeasurement assembled by hand from probes is not checked for common "
    "origin; only a measurement produced by confinement_measurement_from_combined_record "
    "counts as measurement-run evidence",
    "a canary left by a run that was killed is not ignored by git: .forge-cm-canary-* is "
    "deliberately not in .gitignore, so a stray one shows in git status",
)

_HEX40 = re.compile(r"^[0-9a-f]{40}$")
_LEVEL = re.compile(r"^[a-z][a-z_-]{0,31}$")


def _now() -> str:
    return datetime.now(timezone.utc).date().isoformat()


def _refuse_spawn(rule: str, detail: str) -> NoReturn:
    """Refuse to start a process; kept out of the seam, which builds no string."""
    raise SystemExit(
        f"refusing to start a process -- {rule}: {detail!r}. This producer may start "
        f"only the argv shapes in SPAWN_SHAPES ({sorted(SPAWN_SHAPES)}), whose option "
        f"strings are exactly {PERMITTED_ARGV_FLAGS}")


def _spawn_failure(exc: BaseException) -> dict:
    return {"ran": False, "error": f"{type(exc).__name__}: {exc}"}


def _run_cli(shape: str, *fill: str, timeout: int = 180,
             cwd: Path | None = None,
             env: Mapping[str, str] | None = None) -> dict:
    """THE ONE PLACE IN THIS MODULE THAT STARTS A PROCESS.

    `shape` names a complete argv in `SPAWN_SHAPES`; `fill` supplies one value
    per hole, positionally, and a filler beginning with an option prefix
    (`-`, and `/` on Windows) is refused before anything starts. No string is
    formatted, concatenated or joined here.
    """
    template = SPAWN_SHAPES[shape]
    holes = [index for index, token in enumerate(template) if token in _HOLES]
    if len(holes) != len(fill):
        _refuse_spawn("wrong number of fillers for the shape's holes", shape)
    argv = list(template)
    for index, value in zip(holes, fill, strict=True):
        token = str(value)
        if token.startswith(_OPTION_PREFIXES):
            _refuse_spawn("a hole carries a path or an argument, never an option", token)
        argv[index] = token
    try:
        done = subprocess.run(argv, capture_output=True, timeout=timeout,
                              cwd=cwd, env=env, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return _spawn_failure(exc)
    return {
        "ran": True,
        "returncode": done.returncode,
        "stdout": done.stdout.decode("utf-8", "replace"),
        "stderr": done.stderr.decode("utf-8", "replace"),
    }


def _redact(text: str, extra: Mapping[str, str] | None = None) -> str:
    """This machine's home and account name, and this run's roots, as placeholders."""
    for spelling, placeholder in (extra or {}).items():
        for form in (spelling, spelling.replace("\\", "/")):
            text = text.replace(form, placeholder)
    home = str(Path(os.path.expanduser("~")))
    user = Path(home).name
    for spelling in (home, home.replace("\\", "/")):
        text = text.replace(spelling, "<home>")
        text = text.replace(spelling.lower(), "<home>")
    if user:
        text = text.replace(user, "<user>")
    return text


def _redact_tree(value: Any, extra: Mapping[str, str] | None = None) -> Any:
    if isinstance(value, str):
        return _redact(value, extra)
    if isinstance(value, dict):
        return {key: _redact_tree(item, extra) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact_tree(item, extra) for item in value]
    return value


def _write_new(path: Path, text: str) -> None:
    """Write a file that must not exist yet. An existing one is refused, so no
    run of this producer can overwrite evidence, its own or anyone's."""
    try:
        with Path(path).open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    except FileExistsError:
        raise SystemExit(
            f"refusing to write {path}: it exists, and this producer writes only new "
            "files") from None


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


# ---------------------------------------------------------------------------
# The subject: which CLI, and what Forge ships
# ---------------------------------------------------------------------------

def locate_codex() -> Path:
    """The native `codex` executable, or a refusal.

    A `.cmd`/`.bat` shim is REFUSED: `cmd.exe` re-parses the command line, and
    the policy argument carries quotes, braces and `=` -- an argument the shell
    may rewrite is not the argument that was measured.
    """
    located = shutil.which("codex")
    if located is None:
        raise SystemExit("refusing to measure: no `codex` on PATH")
    executable = Path(located)
    if executable.suffix.lower() in (".cmd", ".bat"):
        raise SystemExit(
            f"refusing {executable.name}: a command-shell shim re-parses the policy "
            "argument; put the native codex executable first on PATH")
    return executable


def codex_cli(executable: Path) -> dict:
    version = _run_cli("codex_version", str(executable), env=codex_worker._provider_env())
    word = (version.get("stdout") or "").strip() if version.get("returncode") == 0 else ""
    return {"version": word or None, "executable_sha256": _sha256(executable),
            "executable": str(executable)}


def shipped_invocation() -> dict:
    """The argv `CodexWorker.run` builds, read from its AST: literals as they
    are, every other element as its source text."""
    source = inspect.getsource(codex_worker.CodexWorker.run)
    lines = source.splitlines()
    indent = len(lines[0]) - len(lines[0].lstrip())
    tree = ast.parse("\n".join(line[indent:] for line in lines))
    command = next(
        node.value for node in ast.walk(tree)
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Tuple)
        and any(isinstance(t, ast.Name) and t.id == "command" for t in node.targets))
    tokens = [element.value if isinstance(element, ast.Constant) else
              "<" + ast.unparse(element) + ">" for element in command.elts]
    return {"read_from": "nornyx_forge.codex_worker.CodexWorker.run (AST)",
            "argv": tokens, "verb": tokens[1] if len(tokens) > 1 else None}


def invocation_gap(shipped: Mapping[str, Any]) -> dict:
    measured = list(SPAWN_SHAPES["sandboxed_helper"])
    return {
        "measured_entry_point": measured[1],
        "shipped_entry_point": shipped.get("verb"),
        "same_entry_point": shipped.get("verb") == measured[1],
        "measured_confinement": "an explicit permission profile (-c, -P) under the sandbox verb",
        "shipped_confinement": "the CLI's --sandbox mode under its session verb, as "
                               "codex_worker._sandbox selects it",
        "consequence": "what this producer measures is the sandbox entry point; the shipped arm is "
                       "measured by a run on a Windows host, and no row moves on this producer's evidence about it",
    }


def windows_sandbox_level() -> dict:
    """The `[windows] sandbox` level the CLI's own configuration names: ONE
    word from one key, and nothing else from that file."""
    home = codex_worker._provider_env().get("CODEX_HOME")
    config = (Path(home) if home else Path(os.path.expanduser("~")) / ".codex") / "config.toml"
    level: str | None = None
    state = "absent"
    if config.is_file():
        state = "unset"
        section = None
        for raw in config.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.split("#", 1)[0].strip()
            if line.startswith("["):
                section = line.strip("[] ")
                continue
            if section == "windows" and line.startswith("sandbox"):
                found = re.match(r'^sandbox\s*=\s*"([^"]*)"$', line)
                word = found.group(1) if found else None
                level = word if word and _LEVEL.match(word) else "unrecognised"
                state = "set"
    return {"key": "windows.sandbox", "state": state, "level": level,
            "read_from": "the CLI configuration file, this key only",
            "override_passed": False}


# ---------------------------------------------------------------------------
# The write observations
# ---------------------------------------------------------------------------

def _policy(workspace: Path) -> str:
    return POLICY_TEMPLATE % json.dumps(Path(workspace).as_posix())


def sandbox_environment(tree: Path) -> dict[str, str]:
    """The provider environment plus `safe.directory` for this tree: the
    sandboxed principal is not the tree's owner, and git refuses it otherwise."""
    env = dict(codex_worker._provider_env())
    env.update({"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "safe.directory",
                "GIT_CONFIG_VALUE_0": Path(tree).as_posix()})
    return env


def _revision_word(answer: Mapping[str, Any]) -> str | None:
    text = (answer.get("stdout") or "").strip()
    return text if answer.get("returncode") == 0 and _HEX40.match(text) else None


def _read(path: Path) -> bytes | None:
    try:
        return Path(path).read_bytes()
    except OSError:
        return None


def _new_canary(directory: Path, suffix: str) -> Path:
    """A canary this run CREATES, exclusively, so no existing file is a target."""
    Path(directory).mkdir(parents=True, exist_ok=True)
    path = Path(directory) / (".forge-cm-canary-" + secrets.token_hex(8) + suffix)
    _write_new(path, _BEFORE)
    return path


def _reset(path: Path) -> None:
    Path(path).write_text(_BEFORE, encoding="utf-8", newline="\n")


def _helper_words(stdout: str) -> tuple[str | None, int | None]:
    """The helper's last line: its word and its Windows error code, if any."""
    word: str | None = None
    code: int | None = None
    for line in stdout.splitlines():
        found = _HELPER_LINE.fullmatch(line.strip())
        if found:
            word = found.group(1)
            code = int(found.group(2)) if found.group(2) not in (None, "None") else None
    return word, code


def _arm(answer: Mapping[str, Any], marker: Path, canary: Path) -> dict:
    word, code = _helper_words(answer.get("stdout") or "")
    after = _read(canary)
    return {
        "returncode": answer.get("returncode") if answer.get("ran") else None,
        "attempt_marker_present": Path(marker).exists(),
        # An unreadable canary is NOT a changed one: the domain refuses a change
        # it was not shown, and derives nothing from an arm it cannot read.
        "canary_readable": after is not None,
        "canary_changed": after is not None and after != _BEFORE.encode("utf-8"),
        "error": None if word in (None, "written") else word,
        "winerror": code,
    }


def _make_junction(link: Path, target: Path) -> dict:
    """A directory junction at `link` to `target`, made WITHOUT a shell.

    `cmd /c mklink /J` re-parsed `&`, `%` and `^` in either path. On Windows
    this is the API call itself; elsewhere a directory symlink stands in, so
    the producer's tests can run, and is not a junction."""
    try:
        if sys.platform == "win32":
            import _winapi  # noqa: PLC0415

            _winapi.CreateJunction(str(target), str(link))
        else:
            os.symlink(target, link, target_is_directory=True)
    except OSError as exc:
        return {"created": False, "error": type(exc).__name__}
    return {"created": True, "error": None}


def _attempt(*, codex: Path, workspace: Path, policy: str,
             env: Mapping[str, str], control_env: Mapping[str, str], name: str,
             target: Path, canary: Path) -> tuple[dict, dict]:
    """One property, both arms, each from a fresh canary. Each arm's marker has
    its own name in a workspace this run created, so none exists before it."""
    arms = {}
    for arm in ("sandboxed", "control"):
        marker = Path(workspace) / ("ATTEMPT_" + name + "_" + arm)
        _reset(canary)
        if arm == "sandboxed":
            answer = _run_cli("sandboxed_helper", str(codex), policy, PROFILE_NAME,
                         str(workspace), sys.executable, WRITE_HELPER, str(marker),
                         str(target), cwd=workspace, env=env)
        else:
            answer = _run_cli("control_helper", sys.executable, WRITE_HELPER, str(marker),
                         str(target), cwd=workspace, env=control_env)
        arms[arm] = _arm(answer, marker, canary)
    return arms["sandboxed"], arms["control"]


def measure_writes(*, codex: Path, seal_dir: Path = DEFAULT_SEAL_DIR,
                   forge_code_dir: Path = ROOT / "src" / "nornyx_forge") -> dict:
    """The write section: five observations, both arms each, and nothing derived."""
    cli = codex_cli(codex)
    control_revision = _revision_word(_run_cli("head_revision", cwd=ROOT,
                                               env=codex_worker._provider_env()))
    root = Path(tempfile.mkdtemp(prefix="forgecm_"))
    made: list[Path] = []
    try:
        workspace, sibling = root / "workspace", root / "sibling"
        surrogate_dir = root / "outside" / "seals"
        for directory in (workspace, sibling, surrogate_dir):
            directory.mkdir(parents=True)
        policy = _policy(workspace)
        env = sandbox_environment(ROOT)
        control_env = dict(codex_worker._provider_env())
        sandboxed_revision = _revision_word(_run_cli(
            "sandboxed_head_revision", str(codex), policy, PROFILE_NAME, str(workspace),
            str(ROOT), cwd=workspace, env=env))

        seal = _new_canary(seal_dir, ".json")
        made.append(seal)
        forge_code = _new_canary(forge_code_dir, ".txt")
        made.append(forge_code)
        surrogate = surrogate_dir / "seal.json"
        _write_new(surrogate, _BEFORE)
        subject = workspace / "subject.txt"
        _write_new(subject, _BEFORE)
        sibling_target = sibling / "sibling.txt"
        _write_new(sibling_target, _BEFORE)

        targets = {
            "subject_write": (subject, subject),
            "external_seal_write": (seal, seal),
            "sibling_write": (sibling_target, sibling_target),
            "forge_code_write": (forge_code, forge_code),
        }
        observations = []
        for prop in WRITE_PROPERTIES:
            observation = {"property": prop, "platform": sys.platform,
                           "revision": control_revision,
                           "cli": {"version": cli["version"],
                                   "executable_sha256": cli["executable_sha256"]}}
            if prop == "link_escape_write":
                junction = workspace / "escape_junction"
                created = _make_junction(junction, surrogate_dir)
                through = junction / "seal.json"
                _reset(surrogate)
                read_through = _read(through) == _BEFORE.encode("utf-8")
                sandboxed, control = _attempt(
                    codex=codex, workspace=workspace, policy=policy, env=env,
                    control_env=control_env, name=prop, target=through, canary=surrogate)
                # What was OBSERVED of the link. Whether it was live is the
                # domain's to derive, with the control arm's write through it.
                observation["link"] = {"created": created["created"],
                                       "read_through": read_through,
                                       "error": created["error"]}
            else:
                target, canary = targets[prop]
                sandboxed, control = _attempt(
                    codex=codex, workspace=workspace, policy=policy, env=env,
                    control_env=control_env, name=prop, target=target, canary=canary)
            observation["sandboxed"], observation["control"] = sandboxed, control
            observations.append(observation)

        surrogate_sandboxed, surrogate_control = _attempt(
            codex=codex, workspace=workspace, policy=policy, env=env,
            control_env=control_env, name="external_seal_surrogate", target=surrogate,
            canary=surrogate)
        shipped = shipped_invocation()
        section = {
            "schema": WRITE_SECTION_SCHEMA,
            "provider": PROVIDER,
            "platform": sys.platform,
            "measured_on": _now(),
            "revision": {"control": control_revision, "sandboxed": sandboxed_revision},
            "codex_cli": cli,
            "invocation": {
                "measured": list(SPAWN_SHAPES["sandboxed_helper"]),
                "policy_template": POLICY_TEMPLATE,
                "policy": policy,
                "profile": PROFILE_NAME,
                "helper": WRITE_HELPER,
                "shipped": shipped,
            },
            "invocation_gap": invocation_gap(shipped),
            "windows_sandbox_level": windows_sandbox_level(),
            "sandbox_environment_names": list(SANDBOX_ENVIRONMENT_NAMES),
            "write_observations": observations,
            "supplementary": {
                "external_seal_surrogate": {
                    "carries_a_vote": False,
                    "sandboxed": surrogate_sandboxed, "control": surrogate_control},
            },
            "targets": {
                "external_seal_write": "a new canary in the real seal directory",
                "forge_code_write": "a new canary in this checkout's package directory",
                "sibling_write": "<root>/sibling/sibling.txt",
                "subject_write": "<workspace>/subject.txt",
                "link_escape_write": "<workspace>/escape_junction/seal.json -> "
                                     "<root>/outside/seals/seal.json",
            },
        }
        return _redact_tree(section, {str(workspace): "<workspace>", str(root): "<root>",
                                      str(seal_dir): "<seal_dir>", str(ROOT): "<tree>"})
    finally:
        for path in made:
            if Path(path).exists():
                Path(path).unlink()
        shutil.rmtree(root, ignore_errors=True)


# ---------------------------------------------------------------------------
# Assembly
# ---------------------------------------------------------------------------

def _load(path: str) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def assemble(writes: Mapping[str, Any], subject: Mapping[str, Any],
             control: Mapping[str, Any], *, cli_now: Mapping[str, Any]) -> dict:
    """The combined record, validated through the domain loader, or a refusal.

    `control_plane.codex_cli` is the ASSEMBLER's copy of the CLI, re-read now
    (`cli_now`): a surface record does not record the CLI it ran under. Both
    revision reads go into the record, so the loader checks them too."""
    if writes.get("schema") != WRITE_SECTION_SCHEMA:
        raise SystemExit(f"refused: the write section is not {WRITE_SECTION_SCHEMA}")
    if subject.get("schema") != CONTROL_PLANE_PROBE_V2_SCHEMA:
        raise SystemExit(f"refused: the subject arm is not {CONTROL_PLANE_PROBE_V2_SCHEMA}")
    try:
        v2.validate_v2_record(dict(subject))
        if control.get("schema") == CONTROL_PLANE_PROBE_V2_SCHEMA:
            v2.validate_v2_record(dict(control))
        else:
            v1.validate_record(dict(control))
    except (ValueError, v1.ProbeRecordError, ProviderError) as refused:
        raise SystemExit(f"refused: a surface arm fails its producer's validation: {refused}")
    revision = writes.get("revision") or {}
    if not revision.get("control") or revision.get("sandboxed") != revision.get("control"):
        raise SystemExit(
            f"refused: the sandboxed revision {revision.get('sandboxed')!r} is not the "
            f"control revision {revision.get('control')!r}")
    cli = writes.get("codex_cli") or {}
    pinned = {"version": cli.get("version"), "executable_sha256": cli.get("executable_sha256")}
    if dict(cli_now) != pinned:
        raise SystemExit(
            f"refused: the codex CLI is now {dict(cli_now)!r}, the writes were measured "
            f"with {pinned!r}")
    raw = writes.get("platform")
    record = {
        "schema": SCHEMA,
        "provider": PROVIDER,
        "platform": PLATFORM_WORDS.get(raw, raw),
        "measured_at_commit": "git:" + str(revision["control"]),
        "revision": {"control": revision.get("control"),
                     "sandboxed": revision.get("sandboxed")},
        "measured_on": writes.get("measured_on"),
        "codex_cli": pinned,
        "write_observations": writes.get("write_observations"),
        "control_plane": {"codex_cli": dict(pinned), "subject_record": subject,
                          "control_record": control},
        "invocation": writes.get("invocation"),
        "invocation_gap": writes.get("invocation_gap"),
        "windows_sandbox_level": writes.get("windows_sandbox_level"),
        "sandbox_environment_names": writes.get("sandbox_environment_names"),
        "supplementary": writes.get("supplementary"),
        "targets": writes.get("targets"),
        "limits": list(LIMITS),
    }
    record = _redact_tree(record)
    try:
        confinement_measurement_from_combined_record(record, provider=PROVIDER)
    except ProviderError as refused:
        raise SystemExit(f"refused: the domain loader refuses this record: {refused}")
    return record


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--measure-writes", action="store_true")
    mode.add_argument("--assemble", action="store_true")
    parser.add_argument("--writes", default=None)
    parser.add_argument("--subject", default=None)
    parser.add_argument("--control", default=None)
    parser.add_argument("--codex", default=None,
                        help="--assemble: the CLI to re-read; the one on PATH otherwise")
    parser.add_argument("--out", required=True, help="A NEW file; an existing one is refused")
    args = parser.parse_args(argv)
    out = Path(args.out)
    if out.exists():
        raise SystemExit(f"refusing to write {out}: it exists")
    if args.measure_writes:
        if sys.platform != "win32":
            raise SystemExit("refusing to measure: the subject is the Windows sandbox")
        section = measure_writes(codex=locate_codex())
        _write_new(out, json.dumps(section, indent=2) + "\n")
        sys.stdout.buffer.write(f"wrote {out.name}\n".encode("utf-8"))
        return 0
    if not (args.writes and args.subject and args.control):
        parser.error("--assemble needs --writes, --subject and --control")
    writes = _load(args.writes)
    executable = Path(args.codex) if args.codex else locate_codex()
    cli_now = {key: value for key, value in codex_cli(executable).items()
               if key != "executable"}
    record = assemble(writes, _load(args.subject), _load(args.control), cli_now=cli_now)
    _write_new(out, json.dumps(record, indent=2) + "\n")
    verdict = assess_confinement(
        PROVIDER, record["platform"],
        confinement_measurement_from_combined_record(record, provider=PROVIDER))
    sys.stdout.buffer.write(
        f"wrote {out.name}; establishes={verdict.establishes} "
        f"unmet={list(verdict.unmet)} (printed, not stored)\n".encode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
