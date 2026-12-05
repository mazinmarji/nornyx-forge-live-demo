"""Write the digest-bound preflight report for one executor contract.

WHAT THIS IS. The one place a preflight report becomes a file. It reads a
contract document, admits it (`executor_contract.load_contract`), has the
observer read this host for it (`executor_observer.observe_this_host`),
compares the two (`executor_preflight.evaluate`) and writes the report's
canonical bytes. It returns the report's SHA-256, which is what a gate binds a
run to; `executor_preflight.verify_report` reads a report back only if its
bytes have that digest.

WHAT IT REFUSES, WRITING NOTHING:
  - a contract document that is not UTF-8 JSON, holds a key twice in one
    object, holds a number JSON cannot carry, or is larger than any contract
    needs. Its digest is taken over the parsed document, so two readings of
    one file must not exist;
  - a contract `load_contract` refuses, with every reason;
  - a contract whose digest is not the one the caller expected, when it
    expected one. That check comes before the host is read;
  - a host that cannot be observed at all: the observer reads Windows only;
  - an output path that already exists. A report is never replaced: a bound
    digest names one file's bytes, and a writer that overwrote would let a
    later preflight stand where an earlier one was bound.

A REFUSED HOST IS STILL REPORTED. When the comparison refuses, the report is
written all the same, verdict "refused", with every finding: it is the record
of why. `verify_report` never accepts it.

WHAT THE DIGEST DOES NOT ESTABLISH. Who wrote the report, or that the facts
still hold when the run starts. Keep the digest where the report's holder
cannot rewrite it; the report's bytes alone prove only their own integrity.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from nornyx_forge.executor_contract import ContractRefused, ExecutorContract, load_contract
from nornyx_forge.executor_observer import observe_this_host
from nornyx_forge.executor_preflight import Observation, evaluate, report_bytes

#: No contract comes near this; a larger document is not a contract.
MAX_CONTRACT_BYTES = 1 << 20


class PreflightRunRefused(ValueError):
    """The preflight could not run, and no report was written."""

    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = problems


@dataclass(frozen=True)
class PreflightRun:
    verdict: str
    contract_sha256: str
    report_sha256: str
    findings: int
    report: Path

    def as_dict(self) -> dict[str, Any]:
        return {"verdict": self.verdict, "contract_sha256": self.contract_sha256,
                "report_sha256": self.report_sha256, "findings": self.findings,
                "report": str(self.report)}


def read_contract(data: bytes) -> ExecutorContract:
    """Admit a contract from its file's bytes, or refuse with every reason."""
    if len(data) > MAX_CONTRACT_BYTES:
        raise PreflightRunRefused([f"the contract is larger than {MAX_CONTRACT_BYTES} bytes"])
    try:
        document = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_keys,
                              parse_constant=_no_constant)
    except (UnicodeDecodeError, ValueError) as exc:
        raise PreflightRunRefused([f"the contract is not one JSON document: {exc}"]) from exc
    try:
        return load_contract(document)
    except ContractRefused as exc:
        raise PreflightRunRefused(list(exc.problems)) from exc


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"the key {key!r} appears twice in one object")
        out[key] = value
    return out


def _no_constant(name: str) -> Any:
    raise ValueError(f"{name} is not a JSON number")


def run_preflight(contract_file: Path, out: Path, *,
                  observe: Callable[[ExecutorContract], Observation] | None = None,
                  expect_contract_sha256: str | None = None) -> PreflightRun:
    """Observe this host for one contract and write the report to `out`.

    `observe` reads the host; by default it is this Windows host's observer."""
    observe = observe or observe_this_host
    try:
        data = contract_file.read_bytes()
    except OSError as exc:
        raise PreflightRunRefused([f"the contract cannot be read: {exc}"]) from exc
    contract = read_contract(data)
    if expect_contract_sha256 is not None and contract.sha256 != expect_contract_sha256:
        raise PreflightRunRefused([f"the contract's sha256 is {contract.sha256}, not the "
                                   f"expected {expect_contract_sha256}"])
    if os.path.lexists(out):
        raise PreflightRunRefused([f"{out} already exists; a report is never replaced"])
    try:
        observation = observe(contract)
    except OSError as exc:
        raise PreflightRunRefused([f"this host cannot be observed: {exc}"]) from exc
    report = evaluate(contract, observation)
    digest = _write_new(out, report)
    return PreflightRun(verdict=report["verdict"], contract_sha256=contract.sha256,
                        report_sha256=digest, findings=len(report["findings"]), report=out)


def _write_new(out: Path, report: Mapping[str, Any]) -> str:
    """Write the report's canonical bytes to a file this call creates, and
    return the SHA-256 of the bytes read back through the same handle."""
    data = report_bytes(report)
    try:
        handle = open(out, "x+b")  # noqa: SIM115 - removed on any failure below
    except FileExistsError as exc:
        raise PreflightRunRefused([f"{out} already exists; a report is never replaced"]) from exc
    except OSError as exc:
        raise PreflightRunRefused([f"the report cannot be created: {exc}"]) from exc
    try:
        with handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
            handle.seek(0)
            written = handle.read()
        if written != data:
            raise OSError("the report read back is not the report written")
    except OSError as exc:
        out.unlink(missing_ok=True)
        raise PreflightRunRefused([f"the report could not be written: {exc}"]) from exc
    return hashlib.sha256(written).hexdigest()
