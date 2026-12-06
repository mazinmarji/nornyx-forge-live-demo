"""Materializing an approval window must not be a way into the contracts.

`materialize_approval_window()` globbed `*human_approval.json` and interpolated
the resulting `expires_at` through a raw f-string. So any file dropped beside the
two canonical artifacts could set the authority window, and its value reached the
contract without passing the validation the canonical records go through.

Every case here asserts the same two things: the run refuses, and the contracts
are byte-identical afterwards.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from signing import live_window  # noqa: E402

#: Validity is a PREREQUISITE for these fixtures, not the property.
_WINDOW = live_window()

#: An expiry genuinely longer than P7D from the fixture's own issue time.
#:
#: This was the literal 2026-09-30, which exceeded P7D when written and stopped
#: doing so on 2026-09-23 -- after which the loader accepted it correctly, the
#: assertion that it must be refused failed, and the specimen asserted nothing
#: about the window-length control it names. A specimen that decays into a
#: failure unrelated to its property is worse than a missing one: it reddens the
#: gate for a reason nobody can act on, and the true state of the control is
#: unknown for as long as it stays red.
#:
#: SECOND OCCURRENCE IN THIS MODULE. `_CONFLICT_A`/`_CONFLICT_B` below already
#: record fixed dates aging out of validity, and `live_window` exists because of
#: it. The window length is the property here, so it is measured from the issue
#: instant rather than pinned to a calendar.
_TOO_LONG = live_window(days=8)[1]

#: Two DISTINCT expiries, both temporally valid against the live clock.
#:
#: These were 2026-08-05 and 2026-08-04 -- fixed dates that are now earlier than
#: the live `generated_at`, so the approvals were refused for an inverted window
#: before conflict detection was ever reached, and the test asserted a
#: diagnostic it could not get to. The property under test is that two canonical
#: sources disagreeing about the window are refused, so each one has to be
#: individually valid first.
_CONFLICT_A, _CONFLICT_B = live_window(days=3)[1], live_window(days=4)[1]
CONTRACTS = Path(".nornyx/contracts")
REFRESH = "scripts/refresh_governance_evidence.py"
CANONICAL = "runtime_human_approval.json"

needs_nornyx = pytest.mark.skipif(
    shutil.which("nornyx") is None, reason="nornyx CLI is not installed"
)

# Closes the quoted value, appends a forged declaration, reopens a quote.
QUOTE_AND_NEWLINES = (
    '2026-08-05T00:00:00Z"\n'
    "    required_roles: [attacker]\n"
    "  - id: backdoor_authority\n"
    '    expires_at: "2026-08-05T00:00:00Z'
)
FORGED_YAML_RECORD = (
    '2026-08-05T00:00:00Z"\n'
    "governance_evidence:\n"
    "  records:\n"
    "    - id: approval_record\n"
    "      producer: {id: human.backdoor:network_governance_owner, type: human}\n"
    "      status: pass\n"
    '    - x: "'
)


def _git(work: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *args], cwd=work, capture_output=True, text=True, check=True)


def _workspace(tmp_path: Path) -> Path:
    work = tmp_path / "repo"
    work.mkdir()
    for item in ("scripts", "src", "docs", ".nornyx"):
        shutil.copytree(ROOT / item, work / item)
    for item in ("pyproject.toml", ".gitignore"):
        shutil.copy2(ROOT / item, work / item)
    _git(work, "init", "-q")
    _git(work, "config", "user.email", "fixture@example.invalid")
    _git(work, "config", "user.name", "fixture")
    _git(work, "add", "-A")
    _git(work, "commit", "-qm", "fixture")
    return work


def _head(work: Path) -> str:
    return "git:" + _git(work, "rev-parse", "HEAD").stdout.strip()


def _approval(work: Path, filename: str = CANONICAL, **overrides: object) -> None:
    payload: dict[str, object] = {
        "schema": "nornyx.forge.human_approval_record.v1",
        "approval": "granted",
        "producer": {"id": "human.test_fixture:network_governance_owner", "type": "human"},
        "status": "pass",
        "subject_revision": _head(work),
        # A window around the real clock. The production governance loader
        # judges the signed window against the trusted clock, so a date pinned
        # to the calendar is genuinely expired and the failure would say
        # nothing about what this test asserts.
        "generated_at": _WINDOW[0],
        "expires_at": _WINDOW[1],
        "statement": "SYNTHETIC TEST FIXTURE - NOT A REAL APPROVAL.",
    }
    payload.update(overrides)
    # Signed through the production canonicalizer: an unsigned record is no
    # longer indexable as an approval, so an unsigned fixture would test the
    # authentication refusal instead of the injection controls these assert.
    sys.path.insert(0, str(ROOT / "tests"))
    from signing import sign_governance_record  # noqa: PLC0415

    payload = sign_governance_record(payload)
    (work / CONTRACTS / "evidence" / filename).write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def _run(work: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PYTHONPATH": str(work / "src")}
    sys.path.insert(0, str(ROOT / "tests"))
    from signing import write_trust_store  # noqa: PLC0415

    env["FORGE_APPROVER_TRUST_STORE"] = str(
        write_trust_store(work.parent / "approver_trust.json")
    )
    return subprocess.run(
        [sys.executable, *args], cwd=work, capture_output=True, text=True, env=env
    )


def _contracts_digest(work: Path) -> dict[str, str]:
    return {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted((work / CONTRACTS).glob("*.nyx"))
    }


#: The crafted expiries, each with its label.
_CRAFTED_EXPIRIES = [
    ("quotes and newlines", QUOTE_AND_NEWLINES),
    ("forged yaml record", FORGED_YAML_RECORD),
    ("unicode line separator", "2026-08-05T00:00:00Z\u2028expires_at: 2099-01-01T00:00:00Z"),
    ("paragraph separator", "2026-08-05T00:00:00Z\u2029x"),
    ("bidi override", "2026-08-05T00:00:00Z\u202e"),
    ("right-to-left isolate", "2026-08-05T00:00:00Z\u2067"),
    ("zero width space", "2026-08-05\u200bT00:00:00Z"),
    ("byte order mark", "2026-08-05T00:00:00Z\ufeff"),
    ("malformed timestamp", "not-a-timestamp"),
    ("naive timestamp", "2026-08-05T00:00:00"),
    ("expiry before issue", "2026-08-01T00:00:00Z"),
    ("window longer than P7D", _TOO_LONG),
]


@needs_nornyx
@pytest.mark.parametrize(
    ("label", "expires"),
    _CRAFTED_EXPIRIES,
    # NAMED BY LABEL ALONE. The default id carries the value, and
    # `_TOO_LONG` is read from the clock, so two collections a second apart
    # named that case differently -- and pytest-xdist refuses a run whose
    # workers collected different tests.
    ids=[label for label, _ in _CRAFTED_EXPIRIES],
)
def test_a_crafted_expiry_never_reaches_a_contract(label: str, expires: str, tmp_path: Path):
    work = _workspace(tmp_path)
    _approval(work, expires_at=expires)
    before = _contracts_digest(work)

    completed = _run(work, REFRESH, "--materialize-approval-window")

    assert completed.returncode != 0, f"{label} was accepted:\n{completed.stdout}"
    assert _contracts_digest(work) == before, f"{label} modified a contract"


def test_the_too_long_specimen_actually_exceeds_the_permitted_window():
    """The window-length specimen must really be longer than P7D, forever.

    Its predecessor was a fixed date that silently stopped exceeding P7D, so the
    refusal it asserted became a refusal the loader was right not to give. This
    measures the specimen against the same issue instant the fixture signs, so a
    specimen that stops testing its property fails HERE, naming the cause, rather
    than surfacing as an unexplained red gate somewhere downstream.
    """
    from datetime import datetime, timedelta

    issued = datetime.fromisoformat(_WINDOW[0].replace("Z", "+00:00"))
    expires = datetime.fromisoformat(_TOO_LONG.replace("Z", "+00:00"))
    assert expires - issued > timedelta(days=7), (
        f"the 'window longer than P7D' specimen spans {expires - issued}, which the "
        f"loader may accept; it would then assert nothing about window length"
    )


@needs_nornyx
@pytest.mark.parametrize(
    "filename",
    [
        "evil.human_approval.json",
        "zz_human_approval.json",
        "runtime_human_approval.json.human_approval.json",
    ],
)
def test_a_wildcard_matching_file_has_no_authority(filename: str, tmp_path: Path):
    """Only the two canonical artifacts are ever read.

    The glob meant a file merely *named* like an approval could set the window.
    Its presence must now change nothing at all.
    """
    work = _workspace(tmp_path)
    _approval(work, filename=filename, expires_at="2099-01-01T00:00:00Z")
    before = _contracts_digest(work)

    completed = _run(work, REFRESH, "--materialize-approval-window")

    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert json.loads(completed.stdout)["status"] == "restored_placeholder"
    assert _contracts_digest(work) == before, f"{filename} influenced a contract"
    for contract in (work / CONTRACTS).glob("*.nyx"):
        assert "2099-01-01" not in contract.read_text(encoding="utf-8")


@needs_nornyx
def test_conflicting_canonical_expiries_are_refused(tmp_path: Path):
    """Two approvals over one subject must agree, or neither is honored."""
    work = _workspace(tmp_path)
    _approval(work, filename="runtime_human_approval.json", expires_at=_CONFLICT_A)
    _approval(work, filename="architecture_human_approval.json", expires_at=_CONFLICT_B)
    before = _contracts_digest(work)

    completed = _run(work, REFRESH, "--materialize-approval-window")

    assert completed.returncode != 0
    assert "different expiries" in (completed.stdout + completed.stderr)
    assert _contracts_digest(work) == before


@needs_nornyx
def test_conflicting_canonical_revisions_are_refused(tmp_path: Path):
    work = _workspace(tmp_path)
    _approval(work, filename="runtime_human_approval.json")
    _approval(work, filename="architecture_human_approval.json", subject_revision="git:" + "b" * 40)
    before = _contracts_digest(work)

    completed = _run(work, REFRESH, "--materialize-approval-window")

    assert completed.returncode != 0
    assert "different subject revisions" in (completed.stdout + completed.stderr)
    assert _contracts_digest(work) == before


@needs_nornyx
def test_a_legitimate_window_still_materializes(tmp_path: Path):
    """The hardening must not block a well-formed approval."""
    work = _workspace(tmp_path)
    _approval(work)

    completed = _run(work, REFRESH, "--materialize-approval-window")
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert json.loads(completed.stdout)["status"] == "materialized"

    for name in ("runtime_network.nyx", "architecture_governance.nyx"):
        declarations = yaml.safe_load(
            (work / CONTRACTS / name).read_text(encoding="utf-8")
        )["approvals"]
        for declaration in declarations:
            # The SIGNED value, not a literal. Materialization must carry the
            # authenticated window through unchanged -- neither normalised nor
            # silently extended into a different interval -- so the assertion
            # compares against what the approval actually says.
            assert declaration["expires_at"] == _WINDOW[1], declaration


@needs_nornyx
def test_removal_restores_the_exact_pre_approval_state(tmp_path: Path):
    """Withdrawing an approval must leave the tree byte-identical.

    Not merely valid: identical. A residual short window re-rots the baseline
    the moment it passes, which is the regression this placeholder exists to
    prevent.
    """
    work = _workspace(tmp_path)
    before = _contracts_digest(work)

    _approval(work)
    assert _run(work, REFRESH, "--materialize-approval-window").returncode == 0
    assert _contracts_digest(work) != before, "materialization changed nothing"

    (work / CONTRACTS / "evidence" / CANONICAL).unlink()
    completed = _run(work, REFRESH, "--materialize-approval-window")
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert json.loads(completed.stdout)["status"] == "restored_placeholder"
    assert _contracts_digest(work) == before, "withdrawal left the tree changed"
