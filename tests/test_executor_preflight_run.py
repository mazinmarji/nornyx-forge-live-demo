"""Writing the digest-bound preflight report.

The observer is injected everywhere except the last two tests, which run this
host's own observer: on Windows it reads the host and the fixture contract's
objects are absent, so the report refuses; elsewhere the host cannot be
observed and nothing is written. Both outcomes are asserted on every
platform, so nothing here skips.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import sys
from pathlib import Path

import pytest
from executor_fixtures import SERVICE, contract, contract_document, passing_observation
from typer.testing import CliRunner

from nornyx_forge import executor_preflight_run
from nornyx_forge.cli import app
from nornyx_forge.executor_contract import canonical_json
from nornyx_forge.executor_observer import Unobservable
from nornyx_forge.executor_preflight import (
    ReportRefused,
    evaluate,
    report_bytes,
    verify_report,
)
from nornyx_forge.executor_preflight_run import (
    MAX_CONTRACT_BYTES,
    PreflightRunRefused,
    read_contract,
    run_preflight,
)


def _contract_file(tmp_path: Path, document: dict | None = None) -> Path:
    path = tmp_path / "contract.json"
    path.write_text(json.dumps(document or contract_document(), indent=2), encoding="utf-8")
    return path


class _Observer:
    """Answers with `observation` and records each contract it was asked about."""

    def __init__(self, observation=None) -> None:
        self.observation = observation or passing_observation()
        self.asked: list[str] = []

    def __call__(self, c):
        self.asked.append(c.sha256)
        return self.observation


def test_a_host_that_holds_the_contract_gets_a_report_a_gate_can_bind(tmp_path: Path) -> None:
    out = tmp_path / "report.json"
    observer = _Observer()
    result = run_preflight(_contract_file(tmp_path), out, observe=observer)
    data = out.read_bytes()
    expected = evaluate(contract(), passing_observation())
    assert data == report_bytes(expected)
    assert (result.verdict, result.findings) == ("pass", 0)
    assert result.contract_sha256 == contract().sha256 == observer.asked[0]
    assert result.report_sha256 == hashlib.sha256(data).hexdigest()
    report = verify_report(data, expected_sha256=result.report_sha256,
                           contract_sha256=result.contract_sha256)
    assert report["verdict"] == "pass"


def test_the_contract_digest_is_that_of_the_document_not_of_its_layout(tmp_path: Path) -> None:
    """Indentation and key order in the file do not change what is bound."""
    path = tmp_path / "contract.json"
    path.write_bytes(canonical_json(contract_document()))
    one = run_preflight(path, tmp_path / "a.json", observe=_Observer())
    two = run_preflight(_contract_file(tmp_path), tmp_path / "b.json", observe=_Observer())
    assert one.contract_sha256 == two.contract_sha256
    assert one.report_sha256 == two.report_sha256


def test_a_host_that_does_not_hold_it_is_reported_and_never_verified(tmp_path: Path) -> None:
    out = tmp_path / "report.json"
    present = dataclasses.replace(passing_observation(), services={SERVICE: True})
    result = run_preflight(_contract_file(tmp_path), out, observe=_Observer(present))
    assert (result.verdict, result.findings) == ("refused", 1)
    report = json.loads(out.read_bytes())
    assert [f["code"] for f in report["findings"]] == ["SERVICE_PRESENT"]
    with pytest.raises(ReportRefused, match="refused this host"):
        verify_report(out.read_bytes(), expected_sha256=result.report_sha256,
                      contract_sha256=result.contract_sha256)


@pytest.mark.parametrize("existing", [b"", b"an earlier report"])
def test_an_existing_report_is_never_replaced_and_the_host_is_not_read(
        tmp_path: Path, existing: bytes) -> None:
    out = tmp_path / "report.json"
    out.write_bytes(existing)
    observer = _Observer()
    with pytest.raises(PreflightRunRefused, match="already exists"):
        run_preflight(_contract_file(tmp_path), out, observe=observer)
    assert out.read_bytes() == existing and observer.asked == []


def test_a_report_path_taken_while_the_host_is_read_is_not_replaced(tmp_path: Path) -> None:
    out = tmp_path / "report.json"

    def racing(c):
        out.write_bytes(b"written meanwhile")
        return passing_observation()

    with pytest.raises(PreflightRunRefused, match="already exists"):
        run_preflight(_contract_file(tmp_path), out, observe=racing)
    assert out.read_bytes() == b"written meanwhile"


def test_an_expected_contract_digest_is_checked_before_the_host_is_read(tmp_path: Path) -> None:
    out = tmp_path / "report.json"
    observer = _Observer()
    with pytest.raises(PreflightRunRefused, match="not the expected"):
        run_preflight(_contract_file(tmp_path), out, observe=observer,
                      expect_contract_sha256="0" * 64)
    assert observer.asked == [] and not out.exists()
    result = run_preflight(_contract_file(tmp_path), out, observe=observer,
                           expect_contract_sha256=contract().sha256)
    assert result.verdict == "pass"


@pytest.mark.parametrize("data, reason", [
    (b"\xff\xfe{}", "not one JSON document"),
    (b"{", "not one JSON document"),
    (b'{"schema": 1} {"schema": 2}', "not one JSON document"),
    (b'{"schema": 1, "schema": 2}', "the key 'schema' appears twice"),
    (b'{"a": {"b": 1, "b": 1}}', "the key 'b' appears twice"),
    (b'{"elevated": NaN}', "NaN is not a JSON number"),
    (b'{"elevated": Infinity}', "Infinity is not a JSON number"),
    (b"[]", "contract: must be an object"),
])
def test_a_document_with_two_readings_or_none_is_refused(data: bytes, reason: str) -> None:
    with pytest.raises(PreflightRunRefused) as refused:
        read_contract(data)
    assert any(reason in problem for problem in refused.value.problems), refused.value.problems


def test_a_document_larger_than_any_contract_is_refused_unread() -> None:
    with pytest.raises(PreflightRunRefused, match="larger than"):
        read_contract(b" " * (MAX_CONTRACT_BYTES + 1))
    assert read_contract(canonical_json(contract_document())).sha256 == contract().sha256


def test_a_contract_the_loader_refuses_is_refused_with_every_reason(tmp_path: Path) -> None:
    document = contract_document()
    document.update(images=[], backend="codex_mxc")
    out = tmp_path / "report.json"
    with pytest.raises(PreflightRunRefused) as refused:
        run_preflight(_contract_file(tmp_path, document), out, observe=_Observer())
    problems = refused.value.problems
    assert any("images: must be a non-empty list" in p for p in problems), problems
    assert any("backend: 'codex_mxc'" in p for p in problems), problems
    assert not out.exists()


def test_an_unreadable_contract_file_is_refused(tmp_path: Path) -> None:
    with pytest.raises(PreflightRunRefused, match="cannot be read"):
        run_preflight(tmp_path / "absent.json", tmp_path / "report.json", observe=_Observer())


def test_a_host_that_cannot_be_observed_gets_no_report(tmp_path: Path) -> None:
    def unobservable(c):
        raise Unobservable("the executor observer reads Windows hosts only")

    out = tmp_path / "report.json"
    with pytest.raises(PreflightRunRefused, match="cannot be observed"):
        run_preflight(_contract_file(tmp_path), out, observe=unobservable)
    assert not out.exists()


def test_a_report_that_cannot_be_created_is_refused(tmp_path: Path) -> None:
    with pytest.raises(PreflightRunRefused, match="cannot be created"):
        run_preflight(_contract_file(tmp_path), tmp_path / "no-such-dir" / "report.json",
                      observe=_Observer())


def test_a_report_that_fails_while_being_written_is_removed(tmp_path: Path,
                                                            monkeypatch) -> None:
    def failing(descriptor: int) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(executor_preflight_run.os, "fsync", failing)
    out = tmp_path / "report.json"
    with pytest.raises(PreflightRunRefused, match="could not be written"):
        run_preflight(_contract_file(tmp_path), out, observe=_Observer())
    assert not out.exists()


# --- the command ---------------------------------------------------------------

def _invoke(*arguments: str):
    return CliRunner().invoke(app, ["executor-preflight", *arguments],
                              env={"COLUMNS": "200"})


def test_the_command_exits_by_what_it_found(tmp_path: Path, monkeypatch) -> None:
    contract_path = _contract_file(tmp_path)
    monkeypatch.setattr(executor_preflight_run, "observe_this_host", _Observer())
    passed = _invoke("--contract", str(contract_path), "--out", str(tmp_path / "a.json"))
    assert passed.exit_code == 0, passed.output
    line = json.loads(passed.output)
    assert line["written"] is True and line["verdict"] == "pass"
    assert line["report_sha256"] == hashlib.sha256((tmp_path / "a.json").read_bytes()).hexdigest()

    present = dataclasses.replace(passing_observation(), services={SERVICE: True})
    monkeypatch.setattr(executor_preflight_run, "observe_this_host", _Observer(present))
    refused = _invoke("--contract", str(contract_path), "--out", str(tmp_path / "b.json"))
    assert refused.exit_code == 2, refused.output
    assert json.loads(refused.output)["verdict"] == "refused"

    again = _invoke("--contract", str(contract_path), "--out", str(tmp_path / "b.json"))
    assert again.exit_code == 1, again.output
    assert json.loads(again.output) == {
        "written": False,
        "problems": [f"{tmp_path / 'b.json'} already exists; a report is never replaced"]}

    wrong = _invoke("--contract", str(contract_path), "--out", str(tmp_path / "c.json"),
                    "--expect-contract-sha256", "0" * 64)
    assert wrong.exit_code == 1 and not (tmp_path / "c.json").exists()


def test_this_hosts_own_observer_reports_or_refuses_by_platform(tmp_path: Path) -> None:
    """Read-only on Windows: the fixture's objects are not on this host, so
    the report is written and refuses. Off Windows nothing is written."""
    out = tmp_path / "report.json"
    if sys.platform == "win32":
        result = run_preflight(_contract_file(tmp_path), out)
        assert result.verdict == "refused" and result.findings > 0
        assert hashlib.sha256(out.read_bytes()).hexdigest() == result.report_sha256
    else:
        with pytest.raises(PreflightRunRefused, match="Windows hosts only"):
            run_preflight(_contract_file(tmp_path), out)
        assert not out.exists()


def test_the_command_on_this_host(tmp_path: Path) -> None:
    out = tmp_path / "report.json"
    done = _invoke("--contract", str(_contract_file(tmp_path)), "--out", str(out))
    if sys.platform == "win32":
        assert done.exit_code == 2, done.output
        assert json.loads(done.output)["verdict"] == "refused" and out.exists()
    else:
        assert done.exit_code == 1, done.output
        assert not out.exists()
