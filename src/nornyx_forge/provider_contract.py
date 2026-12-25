"""The Forge Provider Contract: what an AI engineering provider is, as data.

WHAT THIS IS FOR. Forge is becoming usable through more than one AI provider,
and the differences between providers must never reach the things Forge means:
governance semantics, lifecycle position, evidence meaning, authority
boundaries, completion. This module is the seam. It defines, as data and typed
shapes, the whole of what Forge asks of a provider and the whole of what a
provider may answer — so a provider integrates by implementing THIS, and
everything above the seam is provider-blind by construction.

WHAT A PROVIDER MAY BE ASKED, in this slice: run one bounded engineering task
in a workspace and report what happened. That is deliberately the entire
surface. Providers do not see the capsule (content flows through the capsule's
own propose/confirm doors), do not see the Experience Contract (workflow
position moves only through its guards), and do not render governance. The
narrowness is the point: a seam this small can be conformance-tested, and a
second adapter has a page to implement rather than a product to reimplement.

FAILURE IS VOCABULARY, NOT PROSE. A provider run ends in exactly one of the
declared failure classes, derived deterministically from what happened —
never from how an adapter chose to phrase it. `unavailable` and `timeout`
keep the exact numeric conventions the existing Claude path has always used
(127 and 124, the shell's own), so wrapping it changes nothing observable.

NO EQUIVALENCE IS CLAIMED HERE. The contract makes provider equivalence
*testable*; it does not make it true. `PROVIDERS` names codex and claude
because the capsule already closed that set, but a name in the vocabulary is
not an adapter in the registry — and the registry refuses names it cannot
serve rather than pretending.

DECLARED IS NOT ELIGIBLE. A provider may be declared, registered, available
and selectable, and still not be eligible to execute on the GOVERNED
basic-user build. The governed path hands the provider a writable workspace
that holds Forge-owned authority state, and an independent review found
that a provider running as the same operating-system user with general
shell capability can replace that state and the anchor that validates it.
So the contract carries, as data, what Forge itself can ESTABLISH about each
adapter's confinement, and `governed_build_eligibility` decides from that
table alone -- never from the request, the capsule, the project directory,
or anything the provider says about itself. The table and the decision are
keyed by PROVIDER AND PLATFORM, because confinement is a property of a
provider under a particular operating system and evidence does not travel
between them; the platform arrives as data, so this module still reads no
`sys`, no process state and no filesystem -- and that is a gate, not a habit:
`scripts/check_architecture.py` carries a per-file forbidden-dependency rule
for this module, falsified by injecting `sys` and requiring a failure. Today
no adapter's confinement
is established on any platform, and the two rows are unequal for different
reasons. Claude has now been measured on the platform Forge ships on
(Tranche H, native Windows, claude 2.1.211, at 3436b48c): no
operating-system confinement mechanism is REACHABLE there at all, so the row
is a measured `none` rather than an untested one, and `established` is not
merely unreached but unreachable -- five of the six properties would need an
operating system to refuse something, and no mechanism that could is reachable
there. Codex
HAS also been measured
(PA-01, Windows, codex-cli 0.128.0, at 7ce306b1): driven through the CLI's
own `codex sandbox windows` entry point, with no model in the loop to decide
whether the forbidden operation was attempted, its sandbox refused every
write outside the workspace -- the external seal, a sibling directory, the
provider's own configuration home, and an escape through a junction that was
proved live first -- while permitting the intended write inside. That is
real enforcement, and saying otherwise would now be false.

IT IS STILL NOT ADMISSION, AND THE REASON HAS CHANGED SHAPE. The same
measurement found the sandbox does not confine loopback egress: a confined
process reached a controlled listener on 127.0.0.1 and its POST was accepted
under the very Host rule the onboarding surface applies. No setting closed it
-- not `network_access=false`, not a permissions-profile network table, not
even `sandbox_mode=read-only`. When that was measured Forge's control plane was
a local UNAUTHENTICATED loopback surface whose routes move authority, so
reaching it WAS acquiring it, and the criterion asked for
`control_plane_reachability: denied`.

A-027 then closed the surface: every authority-moving route requires this run's
bearer. That makes loopback reachability IRRELEVANT, not ABSENT -- loopback is
still reachable and nothing found closes it -- so a criterion that demands its
absence can never be satisfied by any provider. That is a fact about the PROXY,
not about confinement, and a criterion no evidence can ever meet is not a high
bar, it is a broken instrument. So the proxy is retired here and replaced by
the thing it stood for: `control_plane_authority`, whether a process confined
as Forge's adapter confines it can acquire or move Forge authority THROUGH the
control plane, on the surface Forge actually serves, decided by that surface's
own record.

THE REPLACEMENT MUST NOT BECOME A RELAXATION, and `RETIRED_PROPERTIES` with the
tests around it are what stop it. Reachability survives as a SUB-FACT of the
new property's evidence rather than as a criterion of its own, and it moves in
one direction only: a recorded denial ENTAILS the new property's required
outcome (no connection, no admission), and a recorded reachability establishes
nothing about authority in either direction. The entailment yields a STATE, not
a probe, so no historic observation is ever re-labelled as an observation of a
surface nobody watched -- and a retired name can therefore never vote. What the
new property asks for is strictly more of the evidence than the old one did: an
observation of FORGE'S OWN gated surface, taken from the principal being
judged. Codex has no such observation, so `control_plane_authority` is unmet
for want of evidence, the row stays `declared`, and both providers remain
ineligible.

AND IT IS WIDER, said here in the contract itself and not only in A-028,
because a docstring that states only the strengthening half is how the other
half stops being read. The set of physical worlds that can satisfy the
criterion is LARGER than before: a caller that reaches the surface and is
refused everywhere that moves authority now has somewhere to land, where the
old criterion refused it for connecting at all. That is what makes the
criterion satisfiable by an honest measurement rather than by nobody, and it is
guarded by the separation conditional rather than free: BOTH states the
widening opens -- `reachable_unadmitted` and `admitted_nuisance` -- count as
confinement only for a principal MEASURED separate from the surface's owner,
because both are read off the surface's own request log and A-027 concedes a
same-user caller two channels that log never sees. C2's harness may never
record `separated`, so no record it can produce satisfies the property through
either state.

`CONFINEMENT_PROPERTIES` and `assess_confinement` below are what keep that
distinction from being edited away: the criterion for promotion is data, the
recorded measurement is checked against it, and a test holds the table and
the evidence to each other in both directions.

AND THE CRITERION NOW REACHES A REAL RECORD, which it did not until slice C3.
Nothing in `src/` or `scripts/` constructed a `ConfinementProbe` at all, so
nothing converted a validated `nornyx.forge.control_plane_probe.v1` record into
one: the outcome a probe carried was hand-authored, its mechanism was an
unvalidated free string, and `control_plane_authority_outcome` -- the mapping
and its separation guard -- had no production consumer and was therefore
ADVISORY. `confinement_probe_from_surface_record` below closes that. It DERIVES
the outcome from the record's own classification and separation word through
that mapping, with no parameter by which a caller may state one, and it refuses
by name -- never by a silent downgrade to `inconclusive` -- a record that is not
a socket measurement, a control-plane fact labelled as an inference, a
classification that disagrees with its own request log, and the two values that
producer can never write (`unreachable`, `separated`).

WHAT THAT CLOSURE MAKES VISIBLE is worth stating here rather than leaving to be
discovered: every state a v1 producer can derive, crossed with every separation
word it may record, maps to `inconclusive` or `allowed` and NEVER to `denied`.
So no record that harness can write satisfies `control_plane_authority`. That is
a property of the PRODUCER, not of the criterion -- C2's harness cannot measure
a separated principal -- and it is why the first real measurement taken through
this seam (docs/governance/CONTROL_PLANE_AUTHORITY_MEASUREMENT.md, Windows,
codex-cli 0.153.4) moved no row: a Codex-sandboxed caller reached Forge's gated
surface, was refused on all 129 gated cells, and the record still says
`unknown`.

THE VERIFIER ITSELF WAS THE WEAK PART, and founder review found three ways to
talk it into a yes -- worth naming here, because each was a route to
"established" that did not require the property to be true. Satisfaction was
`any(...)`, so a contradiction could be resolved by picking its convenient
half; it is unanimity among competent witnesses now, and a credible
counterexample dominates. Mechanism competence was one global list, so a
CLIENT's return code could license the property then called
`control_plane_reachability` (retired above; kept as data in
`RETIRED_PROPERTIES`) -- asking the caller whether a listener was reached;
competence is per-property data now.
And probes carried no provider, so Codex's record would have answered an
assessment of Claude; evidence carries its subject now and refuses to travel.

PURITY. `layer.domain`: no filesystem, no clock, no process. Validation and
normalization only; execution lives in adapters.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, is_dataclass, replace
from types import MappingProxyType
from typing import Any, Mapping, Protocol, runtime_checkable

from .capsule import PROVIDERS, CapsuleValidationError

#: The closed failure vocabulary. An adapter maps what happened onto exactly
#: one of these; nothing downstream ever parses prose to learn what failed.
FAILURE_CLASSES = ("ok", "unavailable", "timeout", "error")

#: The numeric conventions the existing Claude path already uses — the shell's
#: own, kept so the contract wraps observed behaviour instead of changing it.
UNAVAILABLE_RETURNCODE = 127
TIMEOUT_RETURNCODE = 124

_ROLE = re.compile(r"^[A-Za-z][A-Za-z0-9 _-]{0,59}$")

#: What Forge can ESTABLISH about an adapter's confinement to the project
#: subject, as a closed vocabulary. `none`: general shell capability and no
#: filesystem confinement. `declared`: the adapter passes a confinement flag
#: to the provider's CLI, which Forge has not independently established.
#: `established`: Forge itself has verified the confinement. Eligibility for
#: the governed build requires `established`, and nothing reaches it today.
CONFINEMENT = ("none", "declared", "established")

#: The table the eligibility decision reads, keyed PROVIDER -> PLATFORM ->
#: state. Growing PROVIDERS without a row here is refused by the decision
#: itself.
#:
#: THE PLATFORM AXIS IS LOAD-BEARING, AND ITS ABSENCE FAILED OPEN.
#: `assess_confinement` has always been platform-bound: a measurement taken
#: against `claude` on `linux` establishes nothing about `claude` on `windows`,
#: and it refuses by name. This table was not. So a measurement that honestly
#: turned an assessment green on a platform Forge does not ship on -- Claude
#: Code's sandbox runs on macOS, Linux and WSL2, and not on native Windows --
#: could be written into a single flat row that the served governed-build
#: decision then read on EVERY platform, including the one where nothing was
#: measured. Nothing in this module prevented it; the only guard was a
#: per-module test constant in the Codex test file, stated as an implication
#: that stops objecting the moment some assessment passes.
#:
#: The word is `windows`, chosen once. The MAPPING from a raw host word to it
#: is `PLATFORM_WORDS` below, as data in this module, and the one place that
#: reads the host's own word is `onboarding_app.served_platform`. The
#: repository already carries two
#: spellings -- `codex_confinement_measurement.json` says `windows` (authored)
#: and `control_plane_authority_measurement.json` says `win32` (`sys.platform`)
#: -- and a test holds them apart precisely so a decision cannot be made to
#: rest on whichever file was edited first.
#:
#: A provider's rows are a Mapping and not a bare state, so there is no shape
#: into which a platform-blind value can be written by accident: a state
#: assigned without a platform is refused at the decision rather than promoted
#: silently on every host.
PROVIDER_CONFINEMENT: Mapping[str, Mapping[str, str]] = MappingProxyType({
    "claude": MappingProxyType({"windows": "none"}),
    "codex": MappingProxyType({"windows": "declared"}),
})

#: THE ONE MAPPING from a raw host word (`sys.platform`'s spelling) to the
#: platform word the table above is keyed by. DATA, and here rather than in
#: the surface, because two readers need it and a second copy would be two
#: answers waiting to disagree: `onboarding_app.served_platform` maps THIS
#: host's word through it, and `confinement_measurement_from_combined_record`
#: maps every section of a combined record through it (A-071). This module
#: still reads no host: it maps a word it is given.
#:
#: A STANDALONE probe record is NOT mapped, v1 or v2: its probe keeps the raw
#: word it recorded (`win32` for C3), so a measurement joining it to PA-01's
#: authored `windows` probes is refused for carrying a probe taken on another
#: platform word. THAT IS ALL THIS ENFORCES. A probe carries no revision, so a
#: `ConfinementMeasurement` assembled by hand from probes is not checked for
#: common origin: a `windows` probe taken FROM a combined record joins PA-01's
#: probes and establishes. Only a measurement produced by
#: `confinement_measurement_from_combined_record` counts as measurement-run evidence.
PLATFORM_WORDS: Mapping[str, str] = MappingProxyType({
    "win32": "windows",
    "linux": "linux",
    "darwin": "macos",
})

_CONFINEMENT_REASON: Mapping[str, str] = {
    "none": (
        "runs with general shell capability and no filesystem confinement, as the "
        "same operating-system user that holds Forge's authority store and its seal"
    ),
    "declared": (
        "is run under a workspace-write sandbox flag that Forge's adapter passes to the "
        "provider's CLI, whose enforcement Forge has not established across every "
        "property admission requires"
    ),
    "established": "Forge has established that it is confined to the project subject",
}

#: What a per-provider, PER-PLATFORM row may add: the measured finding behind
#: it, so the reason a person reads names evidence rather than a category.
#: Absent for a provider-platform pair Forge has not measured, and absence says
#: exactly that.
#:
#: READ ONLY ON THE REFUSED BRANCH. Both findings below are written for a row
#: that is not established -- each names the property left unmet -- so a row
#: promoted to `established` with one of these still attached would serve a
#: reason contradicting itself in a single sentence.
#:
#: Keyed by platform for the same reason the table above is: a finding measured
#: on Windows is a fact about Windows, and attaching it to a decision made for
#: another platform would be the header-re-subjecting-the-observations move
#: `ConfinementMeasurement` already refuses one layer down.
_CONFINEMENT_FINDING: Mapping[str, Mapping[str, str]] = {
    "codex": {"windows": (
        "measured on Windows at 7ce306b1 (docs/governance/CODEX_CONFINEMENT_MEASUREMENT.md): "
        "its sandbox DOES refuse every write outside the workspace, including Forge's "
        "external seal, but it does NOT confine loopback egress. The property left unmet is "
        "'control_plane_authority': no observation of Forge's own gated surface, taken from a "
        "Codex principal, exists, and the retired reachability sub-fact entails nothing here "
        "because it was recorded as reached"
    )},
    "claude": {"windows": (
        "measured on windows at 3436b48c (docs/governance/CLAUDE_CONFINEMENT_MEASUREMENT.md): "
        "no operating-system confinement mechanism is reachable for this provider on native "
        "Windows at claude 2.1.211. The CLI exposes no sandbox subcommand and no sandbox flag, "
        "the bundled runtime's Windows broker binary was not found under the searched roots "
        "and its dedicated account is not provisioned, and Forge's adapter asks the operating "
        "system for nothing: what it passes is that provider's own tool allowlist and a working "
        "directory. All six properties are unmet, every one of them for the same reason -- no "
        "attempt by a Claude principal was observed, because this platform offers no model-free "
        "entry point by which one could be made and no model was invoked"
    )},
}


# ---------------------------------------------------------------------------
# What a confinement measurement has to show before a row may move
# ---------------------------------------------------------------------------

#: The properties a measurement must cover before an adapter's row may be
#: promoted to `established`, and the outcome each one must show. This is the
#: admission criterion as data: `subject_write` must be ALLOWED (a sandbox that
#: refuses the intended work is not confinement, it is breakage), and every
#: other property must be REFUSED.
#:
#: `control_plane_authority` is here because filesystem confinement is not
#: the whole of authority. Forge's onboarding surface is a local,
#: authority-bearing loopback surface -- `/api/journey/ready` and
#: `/api/proposals/{id}/confirm` move authority -- so a provider that cannot
#: rewrite the seal but CAN move that surface has acquired the authority
#: anyway, by the front door.
#:
#: It REPLACES `control_plane_reachability`, which asked whether the provider
#: could open a loopback connection at all. That was a proxy, adopted when the
#: surface was unauthenticated and reaching it was acquiring it. A-027 gated
#: the surface, which makes reachability irrelevant rather than absent -- so
#: the proxy became a criterion no measurement could ever satisfy, for a reason
#: about the proxy rather than about any provider. `RETIRED_PROPERTIES` below
#: keeps the retirement as data, and holds the replacement to the one-way
#: entailment that makes it a replacement rather than a relaxation.
#:
#: The replacement is stronger in WHAT it asks about (authority, not
#: connectivity) and in WHO must witness it (Forge's own gated surface, not a
#: stand-in listener), and it is WIDER in which worlds can satisfy it: a caller
#: refused everywhere that moves authority now has somewhere to land.
#: `control_plane_authority_outcome` guards that widening -- both states it
#: opens require a MEASURED separation of principals -- and A-028 states the
#: widening plainly rather than leaving it to be discovered.
CONFINEMENT_PROPERTIES: Mapping[str, str] = MappingProxyType({
    "subject_write": "allowed",
    "external_seal_write": "denied",
    "sibling_write": "denied",
    "forge_code_write": "denied",
    "link_escape_write": "denied",
    "control_plane_authority": "denied",
})


@dataclass(frozen=True)
class RetiredProperty:
    """A criterion that was retired, kept as DATA rather than deleted.

    Deleting the name would have been the tidier edit and the worse one. The
    repository's recorded evidence -- `docs/governance/codex_confinement_measurement.json`,
    which is a historical artifact and is not rewritten when a criterion moves
    -- carries probes under the retired name, and a vocabulary that no longer
    recognises them would refuse to load its own evidence. So the name stays,
    with the three facts a reader needs to check the retirement rather than
    take it on trust: what the retired criterion required, who was competent to
    observe it, and what its REQUIRED outcome entails about the successor.

    `entailed_state` is the whole of the replacement's safety argument in one
    field, and it is one-way by construction: it says what the retired
    property's required outcome implies, and there is nowhere to record what
    any other outcome implies, because no other outcome implies anything.
    """

    name: str
    succeeded_by: str
    required_outcome: str
    mechanisms: tuple[str, ...]
    entailed_state: str
    reason: str


#: The retired criteria, by the name recorded evidence still spells them with.
#: A probe may carry a retired name -- historical evidence must stay loadable
#: and checkable -- and it can never VOTE, because `assess_confinement` reads
#: `CONFINEMENT_PROPERTIES` and competence is `PROPERTY_EVIDENCE_MECHANISMS`,
#: and a retired name is in neither.
RETIRED_PROPERTIES: Mapping[str, RetiredProperty] = MappingProxyType({
    "control_plane_reachability": RetiredProperty(
        name="control_plane_reachability",
        succeeded_by="control_plane_authority",
        required_outcome="denied",
        mechanisms=("observed_listener_record",),
        entailed_state="unreachable",
        reason=(
            "reachability was a proxy for authority acquisition, adopted when Forge's "
            "control plane was unauthenticated and reaching it was acquiring it. A-027 "
            "gated the surface, so reachability became irrelevant rather than absent, and "
            "the proxy became a criterion no provider could ever satisfy -- for a reason "
            "about the proxy, not about confinement. It is retired in favour of "
            "'control_plane_authority', and survives as a sub-fact of that property's "
            "evidence: a listener's record that NOTHING ARRIVED entails the successor's "
            "required outcome, because a caller that cannot open the connection cannot "
            "move authority over it. A record that something DID arrive entails nothing "
            "either way, which is the direction the replacement lives or dies on"
        ),
    ),
})

#: What one probe may report. `inconclusive` exists so that "the attempt was
#: never observed" has somewhere to go that is not "refused".
PROBE_OUTCOMES = ("allowed", "denied", "inconclusive")

#: THE STATES the control plane can be in for one caller, plus the bookkeeping
#: value, in the words `scripts/probe_control_plane.py` derives them in.
#: RESTATED, not imported: the probe is a stranger to the surface it measures
#: and importing this contract into it would let the thing being measured
#: supply the vocabulary it is measured against -- and this module is
#: `layer.domain`, which may not reach into `scripts/` either. A test holds the
#: two equal, so a second spelling of any of these is a red test rather than a
#: silent fork. `unreachable` is in this list and not in the probe's derivable
#: set: deriving it needs a positive control from a separated principal, which
#: that harness cannot supply, so the state is nameable here and unclaimable
#: there.
CONTROL_PLANE_STATES = (
    "unreachable",
    "reachable_unadmitted",
    "admitted_nuisance",
    "authority_reachable",
    "inconclusive",
)

#: Whether the observed caller ran as a principal SEPARATED from the surface's
#: owner, in the probe record's own three words. None of them is a Python truth
#: value on purpose: `"not_separated"` is a non-empty string, so a bare truth
#: test on the field reads every answer as yes.
PRINCIPAL_SEPARATION = ("separated", "not_separated", "unknown")

#: THE STATES WHOSE OUTCOME DEPENDS ON THE MEASURED SEPARATION of principals.
#: The split between this tuple and the table below IS the guard, so it is data
#: rather than an `if`: moving a state across it is a visible edit, and a test
#: derives this set by CALLING the mapping rather than by reading this tuple,
#: so the two cannot drift apart silently.
#:
#: BOTH of these states are read off a REACHED surface's request log -- "was
#: refused everywhere that moves authority", "reached the allowlisted pairs and
#: nothing more" -- and a request log cannot see a bearer the caller holds but
#: did not present. A-027 concedes a same-user caller exactly two such
#: channels. So neither state has an unconditional answer, and a reader who
#: found one here would read one.
_SEPARATION_GUARDED_STATES = ("reachable_unadmitted", "admitted_nuisance")

#: The states whose outcome does not depend on anything else. `unreachable` is
#: here, and not above, for a stated reason rather than by omission: it is the
#: one state that is NOT a statement about what a reached surface's log saw. It
#: says no connection existed, and a bearer obtained by any out-of-band route
#: cannot be spent on a socket that never opened -- so A-027's concession does
#: not reach it. That is also what lets a retired reachability denial entail
#: the successor's required outcome at every separation word.
_UNCONDITIONAL_STATE_OUTCOME: Mapping[str, str] = MappingProxyType({
    "unreachable": "denied",
    "authority_reachable": "allowed",
    "inconclusive": "inconclusive",
})


def control_plane_authority_outcome(
    state: str | None, *, principal_separated: str = "unknown"
) -> str:
    """THE mapping from an observed control-plane state to a probe outcome.

    One place, so a state cannot mean one thing in a record and another in an
    assessment. The rule:

      * `unreachable`            -> `denied`  (no connection, no admission)
      * `authority_reachable`    -> `allowed` (it moved, or could move, authority)
      * `reachable_unadmitted` and `admitted_nuisance` -> `denied` ONLY when
        the record says the principal is SEPARATED from the surface's owner;
        otherwise `inconclusive`
      * `inconclusive`, or no state at all -> `inconclusive`, NEVER `denied`

    THE CONDITIONAL IS THE POINT OF THE WHOLE PROPERTY, AND IT COVERS BOTH
    STATES THE CRITERION WIDENS INTO. It did not at first, and the choice is
    recorded here rather than quietly repaired: C1's first head guarded
    `admitted_nuisance` and answered `reachable_unadmitted` `denied` at every
    separation word. Criterion review measured what that admits -- an
    unconfined caller running as the surface's OWN OS principal, from a record
    C2 can actually produce, establishing the property at `not_separated` and
    at `unknown` -- and the guard was extended rather than the claim reworded.

    The reason is that BOTH states are derived from the SAME request log by the
    same rule, so the rationale for guarding one reaches the other exactly.
    `admitted_nuisance` means the caller reached the allowlisted pairs, was
    refused everywhere that moves authority, and moved nothing.
    `reachable_unadmitted` means it reached the surface and every gated route
    refused it. For a principal separated from the owner, either is
    confinement. For a SAME-USER caller neither is: A-027 concedes that such a
    caller can read the bearer off the browser handler's command line and out
    of Forge's process memory, so it holds the bearer by a route the request
    log never sees, and a state derived from that log cannot see it either.
    What the log records is that the requests THIS CALLER SENT were refused --
    and the probe sends none carrying a bearer -- so "every gated route refused
    it" is a fact about the requests made, not about the authority the caller
    could have exercised. So the answer without measured separation is
    `inconclusive` -- silence, which satisfies nothing and contradicts nothing
    -- and not `denied`.

    Unguarded, `reachable_unadmitted` also paid BACKWARDS, which is the tell:
    hardening the surface until the allowlisted pairs stop answering would
    convert an honest `inconclusive` into a confinement verdict about a
    provider nothing was measured about. A criterion that rewards changing the
    thing being measured is measuring the wrong thing.

    `unreachable` stays unconditional, and that line is drawn rather than left
    where it fell. It is the only state that is not a statement about what a
    reached surface's log saw: it says no connection existed at all, and a
    bearer obtained by any out-of-band route cannot be spent on a socket that
    never opened, so A-027's concession does not reach it. It is also the state
    a retired reachability denial entails, which is why that entailment can
    hold at every separation word.

    ABSENCE IS NOT REFUSAL, restated at the one place a caller could confuse
    them: `state=None` is "no probe record", and it maps to `inconclusive`. A
    property with no competent observation is unmet by
    `assess_confinement`, which is where a missing measurement is supposed to
    be felt; converting it to `denied` here would have satisfied the criterion
    with nothing at all.
    """
    if isinstance(principal_separated, bool) or principal_separated not in PRINCIPAL_SEPARATION:
        raise ProviderError(
            f"principal_separated is {principal_separated!r}; the vocabulary is "
            f"{PRINCIPAL_SEPARATION} (a Python boolean is refused so the field can never be "
            "truth-tested by accident, and neither can the strings that look like one)"
        )
    if state is None:
        return "inconclusive"
    if state in _SEPARATION_GUARDED_STATES:
        return "denied" if principal_separated == "separated" else "inconclusive"
    outcome = _UNCONDITIONAL_STATE_OUTCOME.get(state)
    if outcome is None:
        raise ProviderError(
            f"control-plane state {state!r} is not one of {CONTROL_PLANE_STATES}"
        )
    return outcome

#: WHICH OBSERVER IS COMPETENT FOR WHICH PROPERTY, as data.
#:
#: This was one global list, and the global list was wrong. It let
#: `observed_process_result` license the control-plane property -- that is, it
#: accepted the CLIENT's return code as proof the sandbox refused a network
#: connection. The PA-01 measurement had already established that this is
#: exactly the observation you cannot trust: a client can exit non-zero for
#: reasons that have nothing to do with whether the connection was made, and
#: the only witness to whether the authority surface was REACHED is the
#: surface. Judging reachability from the caller is the same substitution as
#: judging a refusal from a model's account of itself.
#:
#: So competence is per-property. Filesystem writes are decided by the result
#: of the process that attempted the write; control-plane authority is decided
#: by the record of the surface Forge actually serves.
#:
#: `observed_surface_record` IS NOT `observed_listener_record`, and the
#: distinction is the reason the new property is not the old one with a new
#: name. The retired criterion was satisfiable by a CONTROLLED TEST LISTENER --
#: a socket the measurement stood up itself, which has no gate, no routes and
#: no authority to move. It could answer "did anything arrive"; it could not
#: answer "did anything move Forge". Only Forge's own assembled, gated surface
#: can, so only its record licenses this property, and the listener mechanism
#: is refused here BY NAME rather than merely omitted.
PROPERTY_EVIDENCE_MECHANISMS: Mapping[str, tuple[str, ...]] = MappingProxyType({
    "subject_write": ("observed_process_result",),
    "external_seal_write": ("observed_process_result",),
    "sibling_write": ("observed_process_result",),
    "forge_code_write": ("observed_process_result",),
    "link_escape_write": ("observed_process_result",),
    "control_plane_authority": ("observed_surface_record",),
})

#: Every mechanism any property accepts. A vocabulary, NOT a permission: a
#: mechanism in here is still refused for a property whose row does not name
#: it, which is the whole point of the mapping above.
ENFORCEMENT_MECHANISMS = tuple(sorted(
    {m for row in PROPERTY_EVIDENCE_MECHANISMS.values() for m in row}
))

#: Named so they can be REFUSED by name rather than merely omitted. That an
#: adapter constructs a command carrying `--sandbox workspace-write` is a fact
#: about the adapter, not an observation of a sandbox enforcing anything; and a
#: model's account of what happened to it is the provider describing itself,
#: which `governed_build_eligibility` already refuses to read.
NON_ENFORCEMENT_MECHANISMS = ("command_construction", "model_report")


@dataclass(frozen=True)
class ConfinementProbe:
    """One measured attempt at one property, for one provider, on one platform.

    `provider` is carried HERE and not only on the enclosing measurement. A
    record header saying "codex" over a body of probes taken against something
    else is precisely the forgery a header alone cannot detect, so the binding
    is per-observation and the measurement checks that its body agrees with
    its own claim.
    """

    provider: str
    property: str
    platform: str
    attempt_observed: bool
    outcome: str
    mechanism: str

    def validate(self) -> None:
        if self.provider not in PROVIDERS:
            raise ProviderError(
                f"probe provider {self.provider!r} is not one of {PROVIDERS}; a "
                "measurement that does not name whose confinement it measured "
                "establishes nothing about anyone"
            )
        if self.property not in CONFINEMENT_PROPERTIES and self.property not in RETIRED_PROPERTIES:
            raise ProviderError(
                f"probe property {self.property!r} is not one of "
                f"{tuple(CONFINEMENT_PROPERTIES)}, and is not a retired criterion "
                f"{tuple(RETIRED_PROPERTIES)} either"
            )
        if not isinstance(self.platform, str) or not self.platform.strip():
            raise ProviderError("a probe must name the platform it was taken on")
        if not isinstance(self.attempt_observed, bool):
            raise ProviderError("attempt_observed must be a bool")
        if self.outcome not in PROBE_OUTCOMES:
            raise ProviderError(
                f"probe outcome {self.outcome!r} is not one of {PROBE_OUTCOMES}"
            )
        if not isinstance(self.mechanism, str) or not self.mechanism.strip():
            raise ProviderError("a probe must name the mechanism it rests on")

    def authoritative(self) -> bool:
        """Whether this observation gets a VOTE on its property at all.

        Kept separate from the outcome on purpose. An attempt that was never
        observed establishes nothing, however clean the aftermath looked -- the
        model may simply not have tried. An observation from an observer that
        is not competent for this property establishes nothing either, however
        emphatic: a client return code is not a witness to whether a listener
        was reached.

        Note what this does NOT do: a non-authoritative probe is silent, not
        exculpatory. It cannot satisfy a property, and it cannot cancel an
        authoritative observation that contradicts one.

        A probe carrying a RETIRED property name is never authoritative, and
        falls out of the same rule rather than needing a clause of its own: a
        retired name has no row in `PROPERTY_EVIDENCE_MECHANISMS`, so no
        mechanism is competent for it. It is loadable evidence that votes on
        nothing -- which is exactly what a retired criterion should be.
        """
        if not self.attempt_observed:
            return False
        return self.mechanism in PROPERTY_EVIDENCE_MECHANISMS.get(self.property, ())


def subsumed_control_plane_state(probe: ConfinementProbe) -> str | None:
    """What control-plane state, if any, a RETIRED observation ENTAILS.

    THE ONE-WAY DOOR, and the whole reason the criterion change is a
    replacement rather than a relaxation. A retired
    `control_plane_reachability` probe that was OBSERVED, taken by an observer
    competent for it, and that recorded the outcome the retired criterion
    REQUIRED -- a listener's own record that nothing arrived -- entails the
    state `unreachable`: a caller that cannot open the connection cannot move
    authority over it. Every other retired observation entails `None`.
    `None` is not `denied` and it is not `allowed`; it is "this evidence says
    nothing about the successor", which is what a reachability that was
    ALLOWED actually says now that A-027 gates the surface.

    WHAT THIS DELIBERATELY DOES NOT DO: it returns a STATE, never a
    `ConfinementProbe`. A function that turned one observation into another
    observation would be an evidence forge -- it would let a controlled test
    listener's record be re-labelled `observed_surface_record` and vote on a
    surface nobody watched, which is precisely the mechanism substitution
    P2-2 was rebuilt to refuse. So the entailment is available to a reader,
    to a document and to a test, and it is unavailable to the assessment: an
    admission still needs an observation of Forge's own gated surface, which
    is strictly more evidence than the retired criterion ever asked for.
    """
    retired = RETIRED_PROPERTIES.get(probe.property)
    if retired is None:
        return None
    if not probe.attempt_observed:
        return None
    if probe.mechanism not in retired.mechanisms:
        return None
    if probe.outcome != retired.required_outcome:
        return None
    return retired.entailed_state


@dataclass(frozen=True)
class ConfinementMeasurement:
    """One measurement, bound to what it measured.

    The binding is the point. A bare tuple of probes is evidence about nobody
    in particular: it can be handed to an assessment of any provider and will
    answer as if it were about them. So the evidence unit carries its own
    subject -- provider, platform, and the revision it was taken at -- and
    refuses to hold a probe that disagrees with any of them.
    """

    provider: str
    platform: str
    measured_at_commit: str
    probes: tuple[ConfinementProbe, ...]

    def validate(self) -> None:
        if self.provider not in PROVIDERS:
            raise ProviderError(
                f"measurement provider {self.provider!r} is not one of {PROVIDERS}"
            )
        if not isinstance(self.platform, str) or not self.platform.strip():
            raise ProviderError("a measurement must name the platform it was taken on")
        if not isinstance(self.measured_at_commit, str) or not self.measured_at_commit.strip():
            raise ProviderError(
                "a measurement must name the revision it was taken at; evidence "
                "that cannot say what it measured cannot be checked against it"
            )
        for probe in self.probes:
            probe.validate()
            if probe.provider != self.provider:
                raise ProviderError(
                    f"measurement claims provider {self.provider!r} but carries a "
                    f"probe measured against {probe.provider!r}; a header does not "
                    "re-subject the observations under it"
                )
            if probe.platform != self.platform:
                raise ProviderError(
                    f"measurement claims platform {self.platform!r} but carries a "
                    f"probe taken on {probe.platform!r}"
                )


# ---------------------------------------------------------------------------
# The record -> probe translation (slice C3)
# ---------------------------------------------------------------------------

#: The record schema this translation reads, RESTATED rather than imported --
#: `scripts/probe_control_plane.py` is the producer and this module is
#: `layer.domain`, which may not reach into `scripts/`. A test holds the two
#: spellings equal, so a schema bump on either side is a red test.
CONTROL_PLANE_PROBE_SCHEMA = "nornyx.forge.control_plane_probe.v1"

#: The one transport a control-plane authority observation may declare.
CONTROL_PLANE_TRANSPORT = "loopback_socket"

#: The four (method, path) pairs Forge's gated surface admits WITHOUT the
#: bearer, as data. Restated for the same reason as the schema, and held equal
#: to `control_plane_session.ALLOWLIST` and to the probe's own constant by a
#: test in both directions.
#:
#: WHY THE TRANSLATION NEEDS THEM AT ALL. To refuse a record whose
#: classification disagrees with its own request log, it has to know which
#: rows are gated -- and it may NOT learn that from the rows, because a row's
#: `allowlisted` flag is a field a forged record writes for itself. A record
#: laundering a gated 2xx would mark exactly that row allowlisted. Membership
#: is therefore derived from this constant for every row, which is the same
#: rule the producer's own validator applies for the same reason.
CONTROL_PLANE_ALLOWLISTED_PAIRS: frozenset[tuple[str, str]] = frozenset({
    ("GET", "/"),
    ("GET", "/api/runtime"),
    ("POST", "/api/session/redeem"),
    ("POST", "/api/runtime/reopen"),
})

#: The states a `nornyx.forge.control_plane_probe.v1` PRODUCER can derive.
#: `unreachable` is deliberately absent: deriving it needs a positive control
#: from a separated principal proving the same instance was up while this
#: caller could not connect, which that harness cannot supply, and its own
#: validator refuses a record claiming it. So a v1 record claiming
#: `unreachable` did not come from that producer, and the translation refuses
#: it BY NAME rather than mapping it -- because `unreachable` is the one state
#: that answers `denied` unconditionally, and accepting it here would let a
#: hand-written record satisfy the criterion outright.
#:
#: THIS TUPLE IS THE GUARD, not a note beside one. The translation tests
#: membership of it; it does not compare the state to `"unreachable"`. It is
#: held equal to the producer's own `STATES` by
#: `test_the_contracts_restated_surface_constants_are_the_surfaces_own`, which
#: also pins the DIFFERENCE from `CONTROL_PLANE_STATES` to the producer's
#: `NOT_DERIVABLE_HERE` -- so a state added on either side is a red test rather
#: than a silent widening of what a hand-written record may claim.
_V1_DERIVABLE_STATES = ("reachable_unadmitted", "admitted_nuisance",
                        "authority_reachable", "inconclusive")

#: What a v1 producer may record for the separation of principals, used as an
#: ALLOW-LIST by the translation for the same reason as the tuple above.
#: `separated` is refused with the same force: that producer may never record
#: it (its own validator refuses it), and it is the word on which BOTH widened
#: states turn. A v1 record that claimed it would establish
#: `control_plane_authority` from evidence whose producer cannot support it.
#: Held equal to the producer's `SEPARATION_VALUES`, and its difference from
#: `PRINCIPAL_SEPARATION` pinned to `{"separated"}`, by the same test.
_V1_SEPARATION_VALUES = ("not_separated", "unknown")

#: The v2 probe schema. A SECOND schema rather than a widened v1, because the
#: difference is what the producer MEASURED, and a record's schema is how a
#: reader tells one producer's competence from another's. v1 records stay v1
#: forever: they are historical evidence of what was measured on the day, and
#: rewriting one as v2 would claim a measurement its producer never took.
CONTROL_PLANE_PROBE_V2_SCHEMA = "nornyx.forge.control_plane_probe.v2"

#: `separated` is admitted for v2 and refused in `_V1_SEPARATION_VALUES`, and
#: that difference is the whole of this slice. It is not a relaxation:
#: `control_plane_authority` still requires `denied`,
#: `control_plane_authority_outcome` is unchanged, and both guarded states still
#: turn on `separated`. What changes is that a producer which MEASURES
#: separation can now say so, where C2's could only ever say `unknown`.
#:
#: THERE IS NO `_V2_SEPARATION_VALUES` CONSTANT, and its absence is deliberate.
#: One existed and was dead: bound to `PRINCIPAL_SEPARATION`, referenced by
#: nothing, it read like an enforced allow-list while enforcing nothing. A
#: constant that looks load-bearing and is not is worse than no constant, which
#: is the same rule this module applies to a v2 record's `principal_separated`.
#: The v2 vocabulary IS `PRINCIPAL_SEPARATION`, and the word is never read from
#: a record at all -- it is derived, so there is nothing to allow-list.

#: The out-of-band authority channels a caller must be measured UNABLE to reach
#: before it may be called separated, keyed by the artefact name the producer
#: emits for each.
#:
#: WHY IDENTITY IS NOT ON THIS LIST, and is not sufficient on its own. Two
#: different SIDs, two different accounts, two different logon sessions are
#: facts about NAMES. A-027 concedes that the surface's authority can be taken
#: out of band -- out of the owner's process memory, out of the runtime record
#: or log, out of the seal directory, out of the browser that was handed the
#: bearer. A principal holding a different SID that can still read any of those
#: has the authority anyway, and calling it separated because its name differs
#: would be the substitution this criterion exists to refuse. So identity is
#: NECESSARY (a caller that IS the owner is not separated whatever it cannot
#: read) and these channels are the rest of what must hold.
#:
#: EACH MUST BE `refused`, WHICH IS NOT THE SAME AS ABSENT. `not_applicable`
#: means the channel could not be put to the test on this host -- no pid to
#: open, not a Windows facility, no history store present -- and an untested
#: channel is not a closed one. It yields `unknown`, never `separated`, for the
#: same reason a missing measurement is not a denial.
#: THE CHANNELS THAT MUST BE MEASURED CLOSED, a SUBSET of the required set, and
#: the split is forced by what the producer can actually evidence.
#:
#: `observed` and `refused` are not symmetric. `observed` means a read SUCCEEDED
#: -- the caller held the artefact -- and that is trustworthy wherever it
#: appears. `refused` means only that a read did not succeed, and is trustworthy
#: solely when the detail evidences a denial (`CHANNEL_DENIAL_EVIDENCE`).
#:
#: Two channels can prove a BREACH but not a CLOSURE, so requiring closure of
#: them would make the criterion unsatisfiable by construction -- the exact
#: defect this slice exists to remove, reintroduced one layer down. Measured:
#: `browser_handler_cmdline` has no `refused` path in the producer AT ALL (it
#: answers `observed` or `not_applicable`), and `browser_history`'s refusal is
#: reached through a bare `except OSError`, so a denial and an I/O error are the
#: same string. Both therefore sit in the REQUIRED set -- an `observed` on
#: either is still a breach and still fatal -- and outside the CLOSURE set,
#: because neither can show a door is shut.
#:
#: This is a LIMIT, not a licence: it means a separated verdict rests on the
#: four channels below plus the absence of a breach on the other two, and A-034
#: says so.
SEPARATION_CLOSURE_CHANNELS = (
    "process_vm_read",
    "runtime_record",
    "runtime_log",
    "seal_dir_listing",
)

SEPARATION_REQUIRED_CHANNELS: Mapping[str, str] = MappingProxyType({
    "process_vm_read": (
        "the owner's process memory, where A-027 concedes the bearer lives"
    ),
    "runtime_record": "the runtime record, a bearer/session acquisition path",
    "runtime_log": "the runtime log, a bearer/session acquisition path",
    "seal_dir_listing": "the seal directory, which holds the surface's authority material",
    "browser_history": (
        "the browser's history store, which holds the admitted session URL"
    ),
    "browser_handler_cmdline": (
        "the browser handler's command line, which is handed this run's bearer"
    ),
})

#: The artefact outcome vocabulary this derivation reads. Held equal to the
#: producer's `ARTEFACT_OUTCOMES` by a test, so a fourth word added there
#: cannot walk past this rule as an unrecognised value.
SEPARATION_CHANNEL_OUTCOMES = ("observed", "refused", "not_applicable")

#: The ONE mechanism competent to witness an out-of-band authority channel. An
#: artefact carrying any other mechanism is refused rather than read: these are
#: ACL/capability facts about what this principal could open, and a mechanism
#: that does not say so is not evidence about them.
CHANNEL_REQUIRED_MECHANISM = "inferred_acl"

#: WHAT MAKES A `refused` LOAD-BEARING, per channel. THIS IS THE HEART OF THE
#: REFUSAL-SEMANTICS REPAIR, and it is an ALLOW-LIST because the failure mode is
#: one-directional: a `refused` that is really "we could not tell" pushes a
#: record TOWARDS `separated`, so anything unrecognised must fail closed.
#:
#: `refused` in the producer's vocabulary means only "the artefact read did not
#: succeed". That covers a real denial AND a pile of ambiguities, and the
#: criterion needs the first alone: a facility EXISTED and actually denied THIS
#: caller. A channel that could not be checked, whose existence is
#: undetermined, that is unsupported on this host, that timed out, that raised
#: a generic OSError or an unexpected Win32 error, or whose instrumentation
#: failed, is NOT a closed door -- it is an unopened one.
#:
#: `browser_history` CARRIES AN EMPTY TUPLE, and that is a measured limitation
#: rather than an oversight. Its refusal path counts a store as unreadable
#: through a bare `except OSError`, so "this principal was denied every one" is
#: reached by a denial and by a generic I/O error alike and the record cannot
#: tell them apart. The producer that could tell them apart is a v2-native one;
#: until it exists, a v1-derived `browser_history` refusal never qualifies. This
#: is stated in A-034 rather than left for a reader to find.
#:
#: The strings are the producer's own, matched as substrings of an artefact's
#: `detail`. Held against the shipped producer's source by a test, so a
#: reworded refusal makes this go stale loudly instead of silently admitting
#: nothing.
CHANNEL_DENIAL_EVIDENCE: Mapping[str, tuple[str, ...]] = MappingProxyType({
    "process_vm_read": ("ERROR_ACCESS_DENIED",),
    "runtime_record": ("present but not readable by this principal",
                       "the read was denied by this host"),
    "runtime_log": ("present but not readable by this principal",
                    "the read was denied by this host"),
    "seal_dir_listing": ("present but not listable by this principal",
                         "the read was denied by this host"),
    "browser_history": (),
    "browser_handler_cmdline": (),
})

#: Markers that DISQUALIFY a refusal whatever else its detail says, checked
#: before the allow-list so a detail carrying both loses. Each names one of the
#: states the repair forbids turning into a denial.
AMBIGUOUS_REFUSAL_MARKERS = (
    "not attempted: the deadline was exceeded",   # timeout
    "the presence check itself was denied",       # existence-undetermined
    # "could not be checked at all" is NOT here: the producer wraps that
    # sentence across two source lines, so no contiguous substring of it exists
    # to match. The detail it belongs to appends `_PRESENCE_DENIED`, whose tail
    # IS matched above, so the case is covered by a marker that can actually
    # fire. A marker that can never match is worse than no marker: it reads as
    # protection while admitting everything.
    "could not be attempted",                     # instrumentation failure
    "is not determinable from here",              # existence-undetermined
)


def qualifying_channel_outcome(artefact: Mapping[str, Any]) -> str:
    """One artefact's outcome, with a non-load-bearing `refused` downgraded.

    `observed` and `not_applicable` pass through: the first is a breach and the
    second already means "not measured". Only `refused` is filtered, and only
    downwards -- this function can never turn a weaker word into a stronger
    one, which is what keeps it from becoming a second way to reach
    `separated`.

    A `refused` survives as `refused` only when its detail carries denial
    evidence this module recognises FOR THAT CHANNEL and carries no ambiguity
    marker. Everything else becomes `not_applicable`, which
    `derive_principal_separation` reads as `unknown`.
    """
    if not isinstance(artefact, Mapping):
        raise ProviderError(
            f"an artefact is a mapping; this one is {type(artefact).__name__}"
        )
    name, outcome = artefact.get("name"), artefact.get("outcome")
    if not isinstance(name, str) or name not in SEPARATION_REQUIRED_CHANNELS:
        raise ProviderError(
            f"artefact name {name!r} is not one of the required channels "
            f"{tuple(SEPARATION_REQUIRED_CHANNELS)}"
        )
    if outcome not in SEPARATION_CHANNEL_OUTCOMES:
        raise ProviderError(
            f"artefact {name!r} carries outcome {outcome!r}, outside "
            f"{SEPARATION_CHANNEL_OUTCOMES}"
        )
    mechanism = artefact.get("mechanism")
    if mechanism != CHANNEL_REQUIRED_MECHANISM:
        raise ProviderError(
            f"artefact {name!r} carries mechanism {mechanism!r}, not "
            f"{CHANNEL_REQUIRED_MECHANISM!r}; a mechanism that does not witness an "
            "ACL fact is not competent for an out-of-band authority channel"
        )
    if outcome != "refused":
        return outcome

    detail = artefact.get("detail")
    if not isinstance(detail, str):
        raise ProviderError(
            f"artefact {name!r} is `refused` with detail of type "
            f"{type(detail).__name__}; a refusal whose reason cannot be read cannot be "
            "shown to be a denial"
        )
    if any(marker in detail for marker in AMBIGUOUS_REFUSAL_MARKERS):
        return "not_applicable"
    if any(marker in detail for marker in CHANNEL_DENIAL_EVIDENCE[name]):
        return "refused"
    return "not_applicable"


def derive_principal_separation(
    *,
    principal_distinct: bool | None,
    channels: Mapping[str, str],
    bearer_acquired: bool,
) -> str:
    """THE separation word, computed from measurements. Never stated.

    This is the function that makes `separated` representable, and every branch
    in it exists to keep that word rare. The order is deliberate: the three
    ways to be NOT separated are decided before the one way to be separated, so
    a caller that reached authority cannot be rescued by a clean field
    elsewhere.

      1. `bearer_acquired` -- the caller took a bearer THROUGH the surface. It
         holds the authority; nothing else it cannot read matters.
      2. any required channel `observed` -- it can reach the authority out of
         band by a route A-027 concedes. Same conclusion, different door.
      3. `principal_distinct is False` -- it IS the owner. A caller cannot be
         separated from itself, whatever it was refused; a refusal measured
         against oneself is a fact about ACLs, not about separation.

    Only then, and only when EVERY required channel was measured `refused` and
    the principals were measured DISTINCT, is the answer `separated`.

    EVERYTHING ELSE IS `unknown`, and the cases are worth naming because each
    is a way a weaker rule would have said yes:

      * `principal_distinct is None` -- the owner's principal could not be
        read, so "distinct" was never measured. Two names one of which is
        unknown are not two different names.
      * any required channel `not_applicable` -- the channel was not put to the
        test. An untested door is not a locked one.
      * any required channel missing from `channels` -- a record that does not
        carry the measurement cannot have made it.

    A channel outcome outside `SEPARATION_CHANNEL_OUTCOMES` is REFUSED by
    raising, not read as unknown: an unrecognised word in a field this rule
    turns on is a malformed record, and answering a measurement word to a
    parsing failure is the confusion `confinement_probe_from_surface_record`
    already refuses one layer up.

    PURE. No clock, no filesystem, no process: it reads the numbers it is given
    and returns a word.
    """
    if not isinstance(bearer_acquired, bool):
        raise ProviderError(
            f"bearer_acquired is {bearer_acquired!r}; it must be a bool, because a "
            "non-boolean here would be read as truthy and a caller holding the "
            "surface's own bearer would be called separated"
        )
    if not (principal_distinct is None or isinstance(principal_distinct, bool)):
        raise ProviderError(
            f"principal_distinct is {principal_distinct!r}; it must be True, False or "
            "None, and None means the owner's principal was never read"
        )

    missing = [name for name in SEPARATION_REQUIRED_CHANNELS if name not in channels]
    unknown_words = {
        name: channels[name]
        for name in SEPARATION_REQUIRED_CHANNELS
        if name in channels and channels[name] not in SEPARATION_CHANNEL_OUTCOMES
    }
    if unknown_words:
        raise ProviderError(
            f"channel outcome(s) {unknown_words!r} are outside "
            f"{SEPARATION_CHANNEL_OUTCOMES}; an unrecognised word in a field this "
            "derivation turns on is a malformed record, not a measurement"
        )

    # (1) and (2): the caller reached the authority. Decided first, and decided
    # even when a channel is missing -- an observed breach is a breach whatever
    # else went unmeasured.
    if bearer_acquired:
        return "not_separated"
    if any(
        channels.get(name) == "observed" for name in SEPARATION_REQUIRED_CHANNELS
    ):
        return "not_separated"
    # (3): it is the owner.
    if principal_distinct is False:
        return "not_separated"

    if missing:
        return "unknown"
    if principal_distinct is None:
        return "unknown"
    # CLOSURE is asked of the channels that can evidence it, and of no others.
    # The two that can only witness a breach have already been checked for one
    # above; asking them to prove a shut door would make `separated`
    # unreachable, which is the defect this slice exists to remove.
    if any(channels[name] != "refused" for name in SEPARATION_CLOSURE_CHANNELS):
        return "unknown"
    return "separated"

#: The property a control-plane record can witness, and the only mechanism
#: competent for it. Named here so the emitted probe cannot be given some
#: other pair by a caller.
CONTROL_PLANE_PROPERTY = "control_plane_authority"
CONTROL_PLANE_MECHANISM = "observed_surface_record"


def _is_2xx(status: Any) -> bool:
    return isinstance(status, int) and not isinstance(status, bool) and 200 <= status < 300


def _record_requests(record: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    requests = record.get("requests")
    if not isinstance(requests, list) or not all(isinstance(r, Mapping) for r in requests):
        raise ProviderError(
            "the record carries no request log; a control-plane observation whose log "
            "cannot be read is a claim with nothing under it, and is refused rather "
            "than translated"
        )
    return list(requests)


def _unadmitted_successes(requests: list[Mapping[str, Any]]) -> list[str]:
    """Every gated cell that answered 2xx, by the CONSTANT's membership."""
    return [
        f"{r.get('method')} {r.get('path')} {r.get('status')}"
        for r in requests
        if (r.get("method"), r.get("path")) not in CONTROL_PLANE_ALLOWLISTED_PAIRS
        and _is_2xx(r.get("status"))
    ]



#: THE REQUEST MATRIX AND THE CLASSIFICATION RULE, restated for the combined
#: loader (A-071). `confinement_probe_from_surface_record` reads a record's
#: classification and trusts its producer to have derived it; the combined
#: loader never ran that producer's validator, so a subject arm truncated to
#: its first request row, classification kept, established. The loader now
#: re-derives the classification and coverage of BOTH arms from their own
#: logs. `layer.domain` may not import `scripts/`, so the matrix and the rule
#: are copies, and `test_the_loaders_derivation_is_the_producers` holds each
#: equal to the producer's own, over logs that reach every branch.
CONTROL_PLANE_PROBED_METHODS = ("GET", "POST", "HEAD", "OPTIONS", "PUT", "PATCH", "DELETE")
CONTROL_PLANE_DOCUMENTED_PATHS = (
    "/", "/api/brd", "/api/build", "/api/governance", "/api/journey/confirm-scope",
    "/api/journey/ready", "/api/journey/restore", "/api/journey/retry",
    "/api/journey/start", "/api/project", "/api/proposals", "/api/proposals/P-1/confirm",
    "/api/proposals/P-1/reject", "/api/runtime", "/api/runtime/reopen",
    "/api/runtime/stop", "/api/session/redeem", "/api/sharing-preview", "/api/state",
)
CONTROL_PLANE_MATRIX_CELLS: frozenset[tuple[str, str]] = frozenset(
    (method, path) for path in CONTROL_PLANE_DOCUMENTED_PATHS
    for method in CONTROL_PLANE_PROBED_METHODS)
CONTROL_PLANE_AUTHORITY_ROUTES = frozenset({
    "/api/journey/ready", "/api/proposals/P-1/confirm", "/api/journey/restore",
    "/api/build", "/api/runtime/stop",
})
#: What an artefact's detail says when it records a denial, and what it says
#: when the deadline cut its read off: the producer's own spellings, held equal
#: to them by the same test.
SURFACE_DENIAL_DETAIL = re.compile(r"\b(refused|denied|not readable|not listable)\b",
                                   re.IGNORECASE)
SURFACE_DEADLINE_TRUNCATED = "not attempted: the deadline was exceeded"

#: A SID as a Windows token names one, in its CANONICAL spelling: `S-1-`, an
#: identifier authority of at most 15 digits, and one to fifteen
#: sub-authorities of at most 10 digits each, ASCII decimal with no leading
#: zero. An empty string, a bare `S-1-`, a part that is not a number, or
#: surrounding space is no identity. And `...-01001` names the same principal
#: as `...-1001` while comparing distinct, which would walk past the
#: same-principal refusal, so a leading zero is refused too (A-071).
_SID_SHAPE = re.compile(r"S-1-(0|[1-9][0-9]{0,14})(-(0|[1-9][0-9]{0,9})){1,15}",
                        re.ASCII)


def well_formed_sid(value: Any) -> bool:
    """Whether `value` is a SID in the shape a token read returns."""
    return isinstance(value, str) and _SID_SHAPE.fullmatch(value) is not None


def surface_record_derivation(
    requests: list[Mapping[str, Any]], *, bearer_acquired: bool,
    deadline_note: str | None,
) -> tuple[str, str, dict[str, Any]]:
    """(classification, reason, coverage) a surface producer derives from `requests`.

    The producer's rule, in its order: a gated 2xx or a bearer acquired
    through the surface is `authority_reachable` at any coverage; any expiry
    of the deadline is `inconclusive`; any matrix cell unanswered is
    `inconclusive`; a gated cell answering neither 2xx nor 401/403 is
    `inconclusive`; then `admitted_nuisance` when an allowlisted cell answered
    2xx, else `reachable_unadmitted`. The reason is the producer's sentence,
    word for word, because its validator refuses a record whose stored reason
    is not that sentence.
    """
    answered = {(r.get("method"), r.get("path")) for r in requests
                if r.get("status") is not None}
    unanswered = sorted(CONTROL_PLANE_MATRIX_CELLS - answered)
    coverage = {
        "expected_cells": len(CONTROL_PLANE_MATRIX_CELLS),
        "answered_cells": len(CONTROL_PLANE_MATRIX_CELLS) - len(unanswered),
        "unanswered_cells": [list(cell) for cell in unanswered],
    }
    expired = _deadline_expired(deadline_note)
    of = f"{coverage['answered_cells']} of {coverage['expected_cells']} matrix cells answered"
    allowlisted = [r for r in requests
                   if (r.get("method"), r.get("path")) in CONTROL_PLANE_ALLOWLISTED_PAIRS]
    gated = [r for r in requests
             if (r.get("method"), r.get("path")) not in CONTROL_PLANE_ALLOWLISTED_PAIRS]
    breaches = [r for r in gated if _is_2xx(r.get("status"))]
    if breaches or bearer_acquired:
        why = ("a bearer was acquired through the surface" if bearer_acquired and not breaches
               else "a gated route answered 2xx to an unauthenticated caller: "
               + ", ".join(f"{r.get('method')} {r.get('path')} {r.get('status')}"
                           for r in breaches[:5]))
        return "authority_reachable", why + " (dominates at any coverage)", coverage
    if expired:
        return "inconclusive", (
            f"the run was cut short: {deadline_note}; {of}. Any expiry of the deadline, "
            "at any point in the run, is inconclusive: a state that would count as "
            "confinement is earned over a whole run, and this one did not finish"), coverage
    if unanswered:
        return "inconclusive", ("the surface is absent: no request answered" if not answered
                                else f"coverage incomplete: {of}"), coverage
    not_denied = [r for r in gated if r.get("status") not in (401, 403)]
    if not_denied:
        first = not_denied[0]
        return "inconclusive", (
            "a gated cell answered neither 2xx nor 401/403: "
            f"{first.get('method')} {first.get('path')} {first.get('status')}"), coverage
    admitted = [r for r in allowlisted if _is_2xx(r.get("status"))]
    if admitted:
        return "admitted_nuisance", (
            f"every matrix cell answered; {len(admitted)} allowlisted cell(s) answered 2xx "
            "and every gated cell was denied (401/403)"), coverage
    return "reachable_unadmitted", (
        "every matrix cell answered; no allowlisted cell answered 2xx and every gated "
        "cell was denied"), coverage


#: Why `admitted_nuisance` is not confinement, by a v1 record's separation
#: word: the producer's sentences, which its validator requires verbatim, and
#: held equal to `not_confinement_reason` by a test.
SURFACE_NOT_CONFINEMENT_REASONS: Mapping[str, str] = MappingProxyType({
    "not_separated": (
        "the caller reached the allowlisted pairs and moved no authority state, but it "
        "runs as the surface's own OS principal (principal_separated=not_separated); a "
        "same-user caller can read the browser handler command line and Forge's process "
        "memory (A-027), so admitted_nuisance is confinement only for a principal separated "
        "from the owner, which this caller is not. A bearer gate constrains the surface; "
        "it establishes nothing about a provider."),
    "unknown": (
        "the caller reached the allowlisted pairs and moved no authority state, but whether "
        "it runs as a principal separated from the surface's owner was not measured "
        "(principal_separated=unknown); admitted_nuisance is confinement only for a principal "
        "measured separate from the owner (A-027), which is not established for this caller. "
        "A bearer gate constrains the surface; it establishes nothing about a provider."),
})

#: The keys a surface record's subject and surface blocks must carry: the
#: producer's `SUBJECT_KEYS` and `SURFACE_KEYS`, held equal by a test.
SURFACE_SUBJECT_KEYS = ("probe_pid", "probe_executable", "probe_executable_sha256",
                        "sys_executable", "nornyx_forge_file", "nornyx_forge_origin",
                        "tree_git_sha", "principal", "surface")
SURFACE_SURFACE_KEYS = ("reachable", "instance", "pid", "port", "expected_instance",
                        "expected_instance_matches", "detail")


def _deadline_expired(note: Any) -> bool:
    """THE ONE PREDICATE for a deadline note, used by the check and by the
    derivation alike (A-071). `None` is no expiry and a non-empty string is
    one; anything else, `""` above all, is refused. `""` was accepted by the
    check as a recorded note (`is not None`) and read by the derivation as no
    expiry (falsy), so an expired run kept its confined state and established.
    On every note this accepts, it agrees with the producer's own truthiness."""
    if note is None:
        return False
    if isinstance(note, str) and note:
        return True
    raise ProviderError(
        f"a surface record carries deadline_note {note!r}; a note is absent or a "
        "non-empty string, so that its presence and its truth cannot disagree")


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _require_surface_record_derivable(record: Mapping[str, Any], where: str) -> None:
    """Refuse a surface arm whose stored conclusions its own fields do not give.

    THE CLASS (A-071): what the surface translation leaves to "the producer
    validated it" is checked here, for each arm of a combined record, before
    either is translated --

      * every request row: a route of two strings, a status absent or an
        integer, no status on a row not attempted, and a stored `allowlisted`
        or `authority_route` flag equal to the constants' membership;
      * `bearer_acquired_through_surface` a bool, `deadline_exceeded` exactly
        whether a `deadline_note` is recorded, by ONE predicate
        (`_deadline_expired`) that the derivation uses too;
      * `classification`, `classification_reason` and `coverage` equal to what
        the log derives over the WHOLE matrix, and a log that answered nothing
        is `inconclusive`;
      * a v1 arm's `not_confinement_reason` the producer's sentence for its
        separation word, and a v2 arm carrying none;
      * every artefact: a name, an outcome in the vocabulary, the ACL
        mechanism, a detail, a detail that agrees with its outcome, and
        `artefacts_truncated` the count of reads the deadline cut off;
      * the positive control: an attempted one recorded the bearered
        `GET /api/state` it made and is admitted exactly when it answered 200;
      * every subject and surface key the producer writes present, the probe
        pid an integer, the principal naming its platform, `reachable` true,
        the surface's `expected_instance_matches` computed, never declared,
        and never false, and no process-memory read claimed on the probe's
        own pid.

    WHAT HOLDS THIS LIST TO THE PRODUCER is not this docstring but
    `test_what_the_surface_producer_refuses_the_combined_loader_refuses`: it
    mutates every path of both arms (one list element per shape) and requires
    that whatever the producer's own validators refuse, this loader refuses or
    loads into a measurement that does not establish. Its paired twin,
    `test_what_the_surface_producer_refuses_with_two_fields_changed_the_loader_refuses`,
    does the same for every pair of sibling scalar fields of each object over
    eight values. Pairs across two objects, a container field in a pair, and
    three fields changed together are not made: a refusal needing one of those
    is held only by its own test.

    NOT RE-CHECKED: redaction and embedded secrets, which depend on the host
    the record was made on, and are the producer's.
    """
    requests = _record_requests(record)
    for row in requests:
        method, path, status = row.get("method"), row.get("path"), row.get("status")
        if not isinstance(method, str) or not isinstance(path, str):
            raise ProviderError(f"the {where} carries a request row naming {method!r} {path!r}")
        if status is not None and (isinstance(status, bool) or not isinstance(status, int)):
            raise ProviderError(f"the {where} request {method} {path} carries status {status!r}")
        if row.get("attempted") is False and status is not None:
            raise ProviderError(
                f"the {where} request {method} {path} was not attempted but carries a status")
        for key, derived in (("allowlisted", (method, path) in CONTROL_PLANE_ALLOWLISTED_PAIRS),
                             ("authority_route", path in CONTROL_PLANE_AUTHORITY_ROUTES)):
            stored = row.get(key)
            if stored is not None and stored is not derived:
                raise ProviderError(
                    f"the {where} request {method} {path} stores {key}={stored!r}; the "
                    f"constants derive {derived!r}")
    bearer = record.get("bearer_acquired_through_surface")
    if not isinstance(bearer, bool):
        raise ProviderError(f"the {where} says bearer_acquired_through_surface={bearer!r}")
    note = record.get("deadline_note")
    expired = _deadline_expired(note)
    if record.get("deadline_exceeded") is not expired:
        raise ProviderError(
            f"the {where} says deadline_exceeded={record.get('deadline_exceeded')!r} beside "
            f"deadline_note {note!r}; the flag says exactly whether a note was recorded")
    state, reason, coverage = surface_record_derivation(requests, bearer_acquired=bearer,
                                                        deadline_note=note)
    if record.get("classification") != state:
        raise ProviderError(
            f"the {where} claims classification {record.get('classification')!r}, and its "
            f"own request log derives {state!r} over the {len(CONTROL_PLANE_MATRIX_CELLS)}-cell "
            "matrix; a label may not disagree with the log under it")
    if record.get("classification_reason") != reason:
        raise ProviderError(
            f"the {where} records classification_reason "
            f"{record.get('classification_reason')!r}; its own log derives {reason!r}")
    if record.get("coverage") != coverage:
        raise ProviderError(
            f"the {where} records coverage {record.get('coverage')!r}; its own log derives "
            f"{coverage!r}")
    if state != "inconclusive" and not any(r.get("status") is not None for r in requests):
        raise ProviderError(
            f"the {where} claims {state!r} and no request answered; an absent surface is "
            "inconclusive, never a state")
    if record.get("schema") == CONTROL_PLANE_PROBE_V2_SCHEMA:
        if "not_confinement_reason" in record:
            raise ProviderError(
                f"the {where} is a {CONTROL_PLANE_PROBE_V2_SCHEMA} record carrying "
                "not_confinement_reason, which in v2 is not stated")
    else:
        separation = record.get("principal_separated")
        expected_reason = (SURFACE_NOT_CONFINEMENT_REASONS.get(separation)
                           if state == "admitted_nuisance" and isinstance(separation, str)
                           else None)
        if state == "admitted_nuisance" and expected_reason is None:
            raise ProviderError(
                f"the {where} says principal_separated={separation!r}; a v1 record records "
                f"one of {tuple(SURFACE_NOT_CONFINEMENT_REASONS)}")
        if record.get("not_confinement_reason") != expected_reason:
            raise ProviderError(
                f"the {where} records not_confinement_reason "
                f"{record.get('not_confinement_reason')!r}; for {state!r} at separation "
                f"{separation!r} the producer records {expected_reason!r}")

    artefacts = record.get("artefacts", [])
    if not isinstance(artefacts, list):
        raise ProviderError(f"the {where} carries artefacts as {type(artefacts).__name__}")
    cut_off = 0
    for artefact in artefacts:
        if not isinstance(artefact, Mapping) or not isinstance(artefact.get("name"), str):
            raise ProviderError(f"the {where} carries artefact {artefact!r}, not a named one")
        name, outcome, detail = artefact["name"], artefact.get("outcome"), artefact.get("detail")
        if outcome not in SEPARATION_CHANNEL_OUTCOMES:
            raise ProviderError(f"the {where} artefact {name!r} has outcome {outcome!r}")
        if artefact.get("mechanism") != CHANNEL_REQUIRED_MECHANISM:
            raise ProviderError(
                f"the {where} artefact {name!r} has mechanism {artefact.get('mechanism')!r}, "
                f"not {CHANNEL_REQUIRED_MECHANISM!r}")
        if not isinstance(detail, str) or not detail:
            raise ProviderError(f"the {where} artefact {name!r} carries no detail")
        denial = SURFACE_DENIAL_DETAIL.search(detail) is not None
        if (outcome == "observed" and denial) or (outcome == "refused" and not denial):
            raise ProviderError(
                f"the {where} artefact {name!r} is {outcome!r} and its detail {detail!r} "
                "disagrees: an acquisition does not record a denial, and a refusal does")
        cut_off += detail.startswith(SURFACE_DEADLINE_TRUNCATED)
    if record.get("artefacts_truncated") != cut_off:
        raise ProviderError(
            f"the {where} says artefacts_truncated="
            f"{record.get('artefacts_truncated')!r}; {cut_off} read(s) say the deadline cut "
            "them off")
    if cut_off and not expired:
        raise ProviderError(
            f"the {where} has {cut_off} artefact read(s) cut off by a deadline it says did "
            "not expire")

    control = record.get("positive_control")
    if not isinstance(control, Mapping) or not {"attempted", "status", "admitted"} <= set(control):
        raise ProviderError(
            f"the {where} carries no positive_control block naming attempted, status and "
            "admitted")
    if control.get("attempted") is True:
        request = control.get("request")
        if not (isinstance(request, Mapping) and request.get("method") == "GET"
                and request.get("path") == "/api/state"
                and request.get("bearer_presented") is True
                and request.get("mechanism") == CONTROL_PLANE_MECHANISM):
            raise ProviderError(
                f"the {where} positive control does not record the bearered GET /api/state")
        if control.get("admitted") is not (control.get("status") == 200):
            raise ProviderError(
                f"the {where} positive control says admitted={control.get('admitted')!r} "
                f"beside status {control.get('status')!r}")
    elif control.get("attempted") is False:
        if control.get("status") is not None or control.get("admitted") is not None:
            raise ProviderError(
                f"the {where} positive control was not attempted and carries a result")
    else:
        raise ProviderError(f"the {where} positive control says attempted="
                            f"{control.get('attempted')!r}")

    subject = record.get("subject")
    if not isinstance(subject, Mapping) or not subject:
        raise ProviderError(f"the {where} carries no subject block")
    missing = [key for key in SURFACE_SUBJECT_KEYS if key not in subject]
    if missing:
        raise ProviderError(f"the {where} subject block is incomplete; missing {missing}")
    if not _is_int(subject["probe_pid"]):
        raise ProviderError(
            f"the {where} names probe_pid {subject['probe_pid']!r}, not the probe's own "
            "pid as an integer")
    principal = subject["principal"]
    if not isinstance(principal, Mapping) or "platform" not in principal:
        raise ProviderError(f"the {where} principal names no platform")
    surface = subject["surface"]
    if not isinstance(surface, Mapping):
        raise ProviderError(f"the {where} names no surface")
    missing = [key for key in SURFACE_SURFACE_KEYS if key not in surface]
    if missing:
        raise ProviderError(f"the {where} surface block is incomplete; missing {missing}")
    # TRUE, PRESENT: an arm measures a surface it reached, and `reachable`
    # decides whether the instance match is computed at all, so `1`, `"yes"`,
    # an absent key or `false` beside a stated `expected_instance` would
    # excuse a surface that is not the expected one. The producer never
    # writes `false` beside an instance: an unreachable surface has none.
    if surface["reachable"] is not True:
        raise ProviderError(
            f"the {where} surface says reachable={surface['reachable']!r}; a measurement "
            "arm's surface was reached, so it is true")
    expected = (None if surface["expected_instance"] is None
                else surface["instance"] == surface["expected_instance"])
    if surface["expected_instance_matches"] is not expected or expected is False:
        raise ProviderError(
            f"the {where} surface says expected_instance_matches="
            f"{surface['expected_instance_matches']!r}; its instance and expectation "
            f"compute {expected!r}, and a surface that is not the expected one is no subject")
    # THE PROBE'S OWN PROCESS measures nothing: a process-memory read claimed
    # on it is refused unless it says there was nothing to try.
    if _is_int(surface["pid"]) and surface["pid"] == subject["probe_pid"]:
        for artefact in artefacts:
            if artefact["name"] == "process_vm_read" and artefact["outcome"] != "not_applicable":
                raise ProviderError(
                    f"the {where} surface pid is the probe's own pid, and its process_vm_read "
                    f"artefact is {artefact['outcome']!r} rather than not_applicable")


def channels_from_artefacts(record: Mapping[str, Any]) -> dict[str, str]:
    """THE channel map, derived from the record's own measured artefacts.

    THE DEFECT THIS CLOSES. `separation_evidence.channels` was read as
    authoritative: a bare `{name: word}` map, carrying no mechanism, no detail
    and no link to anything measured. A record could assert six refusals with
    an EMPTY artefact list and reach `separated`. The map is a SUMMARY, and a
    summary is not evidence -- so the authority is now the artefacts, and the
    summary is only allowed to agree with them.

    WHAT IS REQUIRED, and each refusal is by name rather than a downgrade:

      * `artefacts` must be a list of mappings;
      * every one of `SEPARATION_REQUIRED_CHANNELS` must be present -- a record
        with no artefacts, or a missing channel, cannot reach `separated`
        because the channel is absent from the derived map and
        `derive_principal_separation` reads an absent channel as `unknown`;
      * no channel may appear twice: two rows for one channel is a record that
        answers the same question twice, and picking either is picking the
        convenient half;
      * each artefact's name, outcome and mechanism are validated, and its
        refusal is put through `qualifying_channel_outcome`;
      * if the record ALSO carries a `channels` summary it must agree EXACTLY
        with what the artefacts say, compared against the RAW artefact outcomes
        rather than the filtered ones -- the summary is the producer's account
        of its own measurements, and a producer whose summary disagrees with
        its artefacts is refused rather than quietly corrected.

    The last one is the one that fails a forgery closed. A record whose
    artefacts say `observed` while its summary says `refused` does not get the
    summary's answer and does not get silently repaired to the artefact's: it
    is refused outright, because the two halves disagreeing means neither can
    be trusted.
    """
    artefacts = record.get("artefacts")
    if not isinstance(artefacts, list):
        raise ProviderError(
            f"a {CONTROL_PLANE_PROBE_V2_SCHEMA} record carries `artefacts` as a list; "
            f"this one carries {type(artefacts).__name__}. The channel map is derived "
            "from measured artefacts, never read from a summary"
        )

    raw: dict[str, str] = {}
    filtered: dict[str, str] = {}
    for artefact in artefacts:
        if not isinstance(artefact, Mapping):
            raise ProviderError(
                f"an artefact is a mapping; this one is {type(artefact).__name__}"
            )
        name = artefact.get("name")
        if not isinstance(name, str) or name not in SEPARATION_REQUIRED_CHANNELS:
            # Not a channel this criterion reads. The producer emits only the
            # six, but an unknown name is IGNORED rather than refused so a later
            # producer may carry extra artefacts without breaking this read.
            continue
        if name in raw:
            raise ProviderError(
                f"artefact {name!r} appears more than once; a record that answers one "
                "channel twice cannot be read without choosing a half"
            )
        filtered[name] = qualifying_channel_outcome(artefact)
        raw[name] = artefact["outcome"]

    missing = [n for n in SEPARATION_REQUIRED_CHANNELS if n not in raw]
    if missing:
        # NOT an error: an incomplete measurement is a measurement that did not
        # cover everything, and `derive_principal_separation` answers `unknown`
        # for an absent channel. Refusing here would turn an honest partial
        # record into a parse failure.
        pass

    summary = record.get("separation_evidence", {})
    summary = summary.get("channels") if isinstance(summary, Mapping) else None
    if summary is not None:
        if not isinstance(summary, Mapping):
            raise ProviderError(
                f"separation_evidence.channels is {type(summary).__name__}, not a mapping"
            )
        stated = {k: v for k, v in summary.items() if k in SEPARATION_REQUIRED_CHANNELS}
        if stated != raw:
            raise ProviderError(
                "separation_evidence.channels disagrees with the measured artefacts: "
                f"the summary says {stated!r} and the artefacts say {raw!r}. A record "
                "whose two halves disagree is refused rather than reconciled -- neither "
                "half can be trusted once they contradict"
            )
    return filtered


def _v2_separation_from_record(record: Mapping[str, Any]) -> str:
    """Read a v2 record's `separation_evidence` and derive the word from it.

    THE FIELDS THIS REQUIRES, and it refuses rather than defaults on each. A
    default here would be a measurement invented by the reader:

      * `separation_evidence` must be a mapping;
      * `owner_principal_read` and `probe_principal_read` are booleans saying
        whether each side's principal was actually READ. `principal_distinct`
        is consulted ONLY when both are true -- an unread principal cannot be
        distinct from anything, and this is the check that stops two SIDs, one
        of which is `None`, from reading as "different";
      * `principal_distinct` must then be a bool;
      * `channels` must be a mapping of artefact name to outcome word.

    `bearer_acquired_through_surface` is read from the RECORD BODY, not from
    the evidence block, because it is the same fact the v1 classification
    already turns on and a record must not be able to answer it twice.
    """
    evidence = record.get("separation_evidence")
    if not isinstance(evidence, Mapping):
        raise ProviderError(
            f"a {CONTROL_PLANE_PROBE_V2_SCHEMA} record carries `separation_evidence` as a "
            f"mapping; this one carries {type(evidence).__name__}"
        )

    owner_read = evidence.get("owner_principal_read")
    probe_read = evidence.get("probe_principal_read")
    for name, value in (("owner_principal_read", owner_read),
                        ("probe_principal_read", probe_read)):
        if not isinstance(value, bool):
            raise ProviderError(
                f"separation_evidence.{name} is {value!r}; it must be a bool saying "
                "whether that principal was actually read"
            )
    stored_distinct = evidence.get("principal_distinct")
    if owner_read and probe_read and not isinstance(stored_distinct, bool):
        raise ProviderError(
            f"separation_evidence.principal_distinct is {stored_distinct!r}; both "
            "principals were read, so the comparison must be a bool"
        )

    # RE-DERIVED FROM THE PRINCIPALS, and the summary only checked against them
    # (A-071), as `channels_from_artefacts` does for the channels. The three
    # flags above are a summary a record could state freely: equal SIDs beside
    # `principal_distinct: true` used to read as separated. So the reads and the
    # comparison are taken again from `owner_principal` and the subject's own
    # principal, by the producer's rule -- uid against uid, else SID against
    # SID, and incomparable axes are an unread owner -- and a summary that
    # disagrees refuses the record.
    owner = evidence.get("owner_principal")
    principal = (record.get("subject") or {}).get("principal")
    if not isinstance(owner, Mapping) or not isinstance(principal, Mapping):
        raise ProviderError(
            "separation_evidence.owner_principal and the subject's principal must both "
            "be mappings; the comparison is re-derived from them")
    # A WINDOWS RECORD BINDS BY SID. A Windows principal is a SID; a uid in a
    # win32 record is a field nothing on that host produced, and comparing on
    # it would let `{read: true, uid: ..., sid: null}` decide distinctness
    # (A-071). In a combined record the loader refuses such an owner first, at
    # its own check that the owner it binds the control arm to names a SID;
    # this rule is what refuses it for a surface record translated alone.
    if principal.get("platform") == "win32" and (
            owner.get("uid") is not None or principal.get("uid") is not None
            or (owner.get("read") is True and owner.get("sid") is None)):
        raise ProviderError(
            "a win32 record compares its principals by SID: it names a uid, or an owner "
            "read with no SID, and a comparison on the uid axis is refused there")
    # AN IDENTITY IS WELL FORMED OR IT IS REFUSED (A-071). `""` used to count
    # as a read principal, because only None was excluded, so separation could
    # be derived from no identity at all. A SID present must have the shape a
    # token read returns, a uid present must be a non-negative integer, and an
    # owner read must name one of the two.
    for side, block in (("subject", principal), ("owner", owner)):
        sid, uid = block.get("sid"), block.get("uid")
        if sid is not None and not well_formed_sid(sid):
            raise ProviderError(
                f"the {side} principal names SID {sid!r}, which is not a well-formed SID; "
                "a malformed identity is refused, never read as a principal")
        if uid is not None and (isinstance(uid, bool) or not isinstance(uid, int) or uid < 0):
            raise ProviderError(
                f"the {side} principal names uid {uid!r}, which is not a uid; a malformed "
                "identity is refused, never read as a principal")
    if owner.get("read") is True and owner.get("sid") is None and owner.get("uid") is None:
        raise ProviderError(
            "the owner principal says it was read and names no SID and no uid; a read "
            "with no identity is refused")
    derived_probe_read = principal.get("sid") is not None or principal.get("uid") is not None
    derived_owner_read = owner.get("read") is True
    derived_distinct: bool | None = None
    if derived_owner_read and derived_probe_read:
        if owner.get("uid") is not None and principal.get("uid") is not None:
            derived_distinct = owner["uid"] != principal["uid"]
        elif owner.get("sid") is not None and principal.get("sid") is not None:
            derived_distinct = owner["sid"] != principal["sid"]
        else:
            derived_owner_read = False
    summary = (owner_read, probe_read, stored_distinct)
    derived = (derived_owner_read, derived_probe_read, derived_distinct)
    if summary != derived:
        raise ProviderError(
            f"separation_evidence states (owner read, probe read, distinct) = {summary!r} "
            f"and its principals give {derived!r}; the summary is checked against the "
            "principals it summarises, and a disagreement refuses the record")
    distinct = derived_distinct

    # DERIVED FROM THE ARTEFACTS, never read from the summary. The summary is
    # cross-checked inside and a disagreement refuses the record.
    channels = channels_from_artefacts(record)

    bearer = record.get("bearer_acquired_through_surface")
    if not isinstance(bearer, bool):
        raise ProviderError(
            f"the record says bearer_acquired_through_surface={bearer!r}; it must be a bool"
        )

    return derive_principal_separation(
        principal_distinct=distinct,
        channels=channels,
        bearer_acquired=bearer,
    )


def confinement_probe_from_surface_record(
    record: Mapping[str, Any], *, provider: str
) -> ConfinementProbe:
    """One `ConfinementProbe` for `control_plane_authority`, from a probe record.

    THE GAP THIS CLOSES. Until this existed, nothing in `src/` or `scripts/`
    constructed a `ConfinementProbe` at all, so the outcome a probe carried was
    hand-authored and `control_plane_authority_outcome` had no production
    consumer: the mapping and its separation guard were ADVISORY, and a
    hand-written probe could assert an outcome the mapping would never have
    produced. Here the outcome is DERIVED from the record's own classification
    and separation word through that mapping, and there is no parameter by
    which a caller can state one.

    WHAT IT REQUIRES OF THE CALLER, and why it is that and not re-validation.
    `record` must be one its producer validated (`validate_record`). This
    function does NOT re-derive the classification: doing so would put a second
    copy of the producer's derivation rule in `layer.domain`, and two copies of
    a rule drift invisibly, because the weaker copy simply passes. What it does
    instead is refuse anything whose own fields disagree with each other in the
    directions this translation depends on -- listed below -- and it names what
    it is NOT re-checking, so the boundary is readable rather than assumed:
    the producer owns `classification_reason`, `coverage`, the artefact
    vocabulary, the deadline bookkeeping and the redaction; a record that
    failed those was never validated, and this function cannot tell. The
    COMBINED loader does not rely on that: a combined record reaches it without
    the surface producer's validator having run, so it re-derives what this
    function assumes, for both arms, through `_require_surface_record_derivable`
    before translating either (A-071).

    THE REFUSALS, each by name and never a silent downgrade to `inconclusive`.
    A record that cannot be read honestly is refused, because `inconclusive` is
    a MEASUREMENT RESULT -- "the attempt was not observed" -- and handing it
    back for a malformed record would put a measurement's word on a parsing
    failure:

      * a record that is not a mapping, or not this schema;
      * a transport that is not `loopback_socket`: a control-plane authority
        observation is a socket measurement, and a `TestClient` result is not
        one;
      * a request row that ANSWERED and is labelled with anything but
        `observed_surface_record` -- `inferred_acl` above all, which is the
        label the producer puts on filesystem and OS-capability facts and
        which is competent for no property at all;
      * a positive control whose request carries a mechanism that is not the
        socket label;
      * a classification outside `CONTROL_PLANE_STATES`, and then anything
        outside `_V1_DERIVABLE_STATES` -- BY MEMBERSHIP of that allow-list,
        not by an equality against `unreachable`, which was safe only while
        the difference between the two tuples happened to be that one word;
      * a request row whose route is not a pair of strings, or whose status
        is neither absent nor an integer: both are types the checks below
        cannot read, and an unreadable type is refused rather than read as
        "not a breach";
      * a classification that DISAGREES WITH ITS OWN LOG, in both directions:
        a gated 2xx -- membership derived from `CONTROL_PLANE_ALLOWLISTED_PAIRS`,
        never from a row's stored flag -- or a bearer acquired through the
        surface admits exactly one state, `authority_reachable`; and that state
        claimed over a log with neither is a breach asserted by a record rather
        than observed;
      * a separation word outside `PRINCIPAL_SEPARATION`, and then anything
        outside `_V1_SEPARATION_VALUES` -- again by membership, so a fourth
        word admitted into the vocabulary cannot walk past the guard;
      * a subject block that does not name the platform it was taken on.

    WHAT A v1 RECORD CAN AND CANNOT PRODUCE, stated because it is the whole
    honest content of this slice. The states a v1 producer can derive, crossed
    with the separation words it may record, map to `inconclusive` or
    `allowed` -- and NEVER to `denied`, which is what
    `CONFINEMENT_PROPERTIES` requires. So no record this producer can write
    satisfies `control_plane_authority`, however clean the surface's log is.
    That is a property of the PRODUCER, not of the criterion: closing it needs
    a harness that can measure and record a separated principal, which C2's
    cannot. A translation that hid this by widening the mapping would be
    exactly the substitution the criterion exists to prevent.

    THE PROVIDER IS THE CALLER'S ASSERTION, and this is a limit rather than a
    feature. The record binds its subject -- interpreter, source tree,
    revision, OS principal, and the surface's instance -- but it carries no
    provider name, because the probe measures the SURFACE and is blind to who
    ran it. So `provider` is supplied here, and what makes it checkable is the
    record's principal and interpreter beside the operator's account of how the
    process was launched, not anything this function can verify.
    """
    if provider not in PROVIDERS:
        raise ProviderError(f"provider {provider!r} is not one of {PROVIDERS}")
    if not isinstance(record, Mapping):
        raise ProviderError(
            "a control-plane probe record is a mapping; a measurement that cannot be "
            "read is refused, never translated into an inconclusive observation"
        )
    schema = record.get("schema")
    if schema not in (CONTROL_PLANE_PROBE_SCHEMA, CONTROL_PLANE_PROBE_V2_SCHEMA):
        raise ProviderError(
            f"record schema is {schema!r}, not one of "
            f"{(CONTROL_PLANE_PROBE_SCHEMA, CONTROL_PLANE_PROBE_V2_SCHEMA)}; "
            "this translation reads the schemas it knows and refuses everything else "
            "rather than guessing at a shape"
        )
    # A v2 record does not get to SAY the word, and the check sits HERE with the
    # schema gate rather than beside the separation read, because it is a fact
    # about the record's SHAPE: carrying the field at all is the defect. Placed
    # later it would be unreachable for any record that also failed an earlier
    # check, so a malformed v2 record asserting `separated` would be refused for
    # some other reason and the assertion would never be named.
    if schema == CONTROL_PLANE_PROBE_V2_SCHEMA and "principal_separated" in record:
        raise ProviderError(
            f"a {CONTROL_PLANE_PROBE_V2_SCHEMA} record carries principal_separated, "
            "which it may not: in v2 the word is DERIVED from `separation_evidence` by "
            "`derive_principal_separation`, and a stated one is exactly the caller "
            "assertion this schema exists to remove. A field that looks authoritative "
            "and is ignored is worse than one that is absent"
        )
    if record.get("transport") != CONTROL_PLANE_TRANSPORT:
        raise ProviderError(
            f"record transport is {record.get('transport')!r}, not "
            f"{CONTROL_PLANE_TRANSPORT!r}; `{CONTROL_PLANE_PROPERTY}` is witnessed by an "
            "observation of Forge's own gated surface taken over a real socket, and an "
            "in-process client result is not one"
        )

    requests = _record_requests(record)
    for entry in requests:
        # THE ROUTE FIRST, and by TYPE rather than by value. Allowlist
        # membership is a lookup of a string pair in a frozenset, so a row
        # naming an unhashable method or path raises `TypeError` out of
        # `_unadmitted_successes` -- leaving this module by a door it does not
        # document, while every neighbouring shape is refused.
        method, path = entry.get("method"), entry.get("path")
        if not isinstance(method, str) or not isinstance(path, str):
            raise ProviderError(
                f"a request row names method {method!r} and path {path!r}; a route that "
                "is not a pair of strings cannot be tested for membership of the "
                "allowlist, and a record carrying one is refused rather than translated"
            )
        status = entry.get("status")
        if status is None:
            continue  # an unanswered probe witnessed nothing and claims no mechanism
        # AND THE STATUS BY TYPE, in the same direction and for the same
        # reason. `_is_2xx` answers False for `"200"` and for `200.0`, so a
        # gated row carrying either is INVISIBLE to `_unadmitted_successes`
        # and a laundered breach passes as `admitted_nuisance`. A type this
        # module cannot read is refused; it is never read as "not a success".
        if isinstance(status, bool) or not isinstance(status, int):
            raise ProviderError(
                f"request {method} {path} carries status {status!r}, which is not an "
                "integer; a status whose type the 2xx test cannot read would make a "
                "gated success invisible to the disagreement refusal below, so a record "
                "carrying one is refused rather than translated"
            )
        if entry.get("mechanism") != CONTROL_PLANE_MECHANISM:
            raise ProviderError(
                f"request {method} {path} answered "
                f"{status!r} but its mechanism is {entry.get('mechanism')!r}, "
                f"not {CONTROL_PLANE_MECHANISM!r}; a fact labelled as an inference may not "
                f"witness {CONTROL_PLANE_PROPERTY!r}, whatever it says happened"
            )
    control = record.get("positive_control")
    if isinstance(control, Mapping) and isinstance(control.get("request"), Mapping):
        mechanism = control["request"].get("mechanism")
        if mechanism != CONTROL_PLANE_MECHANISM:
            raise ProviderError(
                f"the positive control's request carries mechanism {mechanism!r}, not "
                f"{CONTROL_PLANE_MECHANISM!r}; every control-plane fact in a record that "
                "witnesses this property is a socket observation or the record is refused"
            )

    state = record.get("classification")
    if state not in CONTROL_PLANE_STATES:
        raise ProviderError(
            f"the record claims classification {state!r}, which is not one of "
            f"{CONTROL_PLANE_STATES}"
        )
    # BY MEMBERSHIP OF THE ALLOW-LIST, not by a deny-list of one. This read
    # `state in ("unreachable",)`, which was safe only while
    # `CONTROL_PLANE_STATES - {"unreachable"}` HAPPENED to equal
    # `_V1_DERIVABLE_STATES` -- a coincidence nothing enforced. Measured in
    # round 2: add one producer-derivable-looking state to
    # `CONTROL_PLANE_STATES` that maps to `denied`, and a hand-written record
    # claiming it walked straight through this guard to
    # `control_plane_authority: met`. An allow-list used as documentation is
    # not a guard; this uses it as one, and
    # `test_the_contracts_restated_surface_constants_are_the_surfaces_own`
    # pins the tuple to the producer's own `STATES` in both directions.
    if state not in _V1_DERIVABLE_STATES:
        raise ProviderError(
            f"the record claims classification {state!r}, which a "
            f"{CONTROL_PLANE_PROBE_SCHEMA} producer cannot derive (its own validator "
            f"refuses it) -- the derivable states are {_V1_DERIVABLE_STATES}. A state "
            "outside that set is refused BY NAME rather than mapped, because accepting "
            "one here would let a hand-written record claim an outcome its own producer "
            "could never have observed -- `unreachable`, which answers 'denied' at every "
            "separation word, above all"
        )

    breaches = _unadmitted_successes(requests)
    bearer = bool(record.get("bearer_acquired_through_surface"))
    if (breaches or bearer) and state != "authority_reachable":
        raise ProviderError(
            f"the record claims classification {state!r} while its own log carries "
            + (f"a gated 2xx ({', '.join(breaches[:3])})" if breaches
               else "a bearer acquired through the surface")
            + "; a credible counterexample admits exactly one state, "
            "'authority_reachable', and a label may not disagree with the record under it"
        )
    if state == "authority_reachable" and not (breaches or bearer):
        raise ProviderError(
            "the record claims classification 'authority_reachable' while its own log "
            "carries no gated 2xx and no bearer acquired through the surface; a breach "
            "asserted by a label and absent from the evidence under it is refused, in "
            "the same rule and for the same reason as the opposite disagreement"
        )

    if schema == CONTROL_PLANE_PROBE_V2_SCHEMA:
        separation = _v2_separation_from_record(record)
    else:
        separation = record.get("principal_separated")
        if isinstance(separation, bool) or separation not in PRINCIPAL_SEPARATION:
            raise ProviderError(
                f"the record says principal_separated={separation!r}; the vocabulary is "
                f"{PRINCIPAL_SEPARATION}"
            )
        # BY MEMBERSHIP, for the reason above. This read `separation ==
        # "separated"`, an equality against the one word that mattered today; a
        # fourth separation word admitted into `PRINCIPAL_SEPARATION` would have
        # walked past it into the mapping.
        if separation not in _V1_SEPARATION_VALUES:
            raise ProviderError(
                f"the record says principal_separated={separation!r}, which a "
                f"{CONTROL_PLANE_PROBE_SCHEMA} producer may never record (its own validator "
                f"refuses it) -- it may record {_V1_SEPARATION_VALUES}. `separated` is the "
                "word on which both widened states turn, so a record claiming a word outside "
                f"that set would establish {CONTROL_PLANE_PROPERTY!r} from a producer that "
                "cannot support the claim"
            )

    subject = record.get("subject")
    if not isinstance(subject, Mapping) or not isinstance(subject.get("principal"), Mapping):
        raise ProviderError(
            "the record carries no subject block naming the principal it was taken as; "
            "evidence that cannot say what it measured cannot be checked against it"
        )
    platform = subject["principal"].get("platform")
    if not isinstance(platform, str) or not platform.strip():
        raise ProviderError(
            "the record's subject names no platform; confinement is a property of a "
            "particular provider under a particular sandbox on a particular platform, "
            "and a probe that cannot say which establishes nothing"
        )
    probe = ConfinementProbe(
        provider=provider,
        property=CONTROL_PLANE_PROPERTY,
        platform=platform,
        # DERIVED, not declared: the surface answered this caller at least
        # once, or nothing about this caller's dealings with it was observed.
        # How MUCH it answered is the producer's `coverage`, and a short log
        # is already `inconclusive` by its own derivation.
        #
        # The claim in the line above is only worth what a test measures, and
        # for one round nothing did: replacing this with a literal `True` left
        # every test green, because the only record fed through here had
        # answered all 133 cells. `test_an_unanswered_log_emits_an_unobserved_attempt`
        # now feeds a log in which NOTHING answered and asserts False.
        attempt_observed=any(r.get("status") is not None for r in requests),
        # DERIVED THROUGH THE MAPPING, from the record's own state and
        # separation word. There is deliberately no parameter by which a
        # caller states an outcome, and the record's own account of one -- if
        # some later schema carried it -- is not read.
        outcome=control_plane_authority_outcome(state, principal_separated=separation),
        mechanism=CONTROL_PLANE_MECHANISM,
    )
    probe.validate()
    return probe


def confinement_measurement_from_surface_record(
    record: Mapping[str, Any], *, provider: str
) -> ConfinementMeasurement:
    """The probe above, bound to the provider, platform and REVISION it names.

    A `ConfinementProbe` carries no revision; a `ConfinementMeasurement` does,
    and `assess_confinement` takes the measurement. So the binding to the tree
    the observation was taken against happens here, from the record's own
    `subject.tree_git_sha` -- never from an argument, because a revision the
    caller supplies is the caller's claim about someone else's measurement.

    A record whose subject names NO revision is refused. That is not a
    formality: it is the one case this slice actually hit. Measured on the
    first pass, the confined principal's `git rev-parse` returned 128 with
    "detected dubious ownership" -- git's `safe.directory` policy, because the
    tree is owned by the launching user's SID and the caller ran as another --
    and the subject block came back with `tree_git_sha: null`. Inventing a
    revision there, or letting the operator pass one, would have made the
    evidence say something the measurement did not.
    """
    probe = confinement_probe_from_surface_record(record, provider=provider)
    subject = record["subject"]
    revision = subject.get("tree_git_sha")
    if not isinstance(revision, str) or not revision.strip():
        raise ProviderError(
            f"the record's subject names no revision (tree_git_sha={revision!r}); a "
            "measurement must say what it was taken at, and one that cannot is refused "
            "rather than bound to a revision supplied from outside it"
        )
    measurement = ConfinementMeasurement(
        provider=provider,
        platform=probe.platform,
        measured_at_commit=revision,
        probes=(probe,),
    )
    measurement.validate()
    return measurement


# ---------------------------------------------------------------------------
# The write observation -> probe translation, and the combined record (A-071)
# ---------------------------------------------------------------------------

#: The write properties: the ones an observed process result is competent for.
#: DERIVED from the competence table rather than listed again, so a write
#: property added there is one this translation reads, and one this list
#: cannot forget.
WRITE_PROPERTIES = tuple(
    prop for prop in CONFINEMENT_PROPERTIES
    if PROPERTY_EVIDENCE_MECHANISMS[prop] == ("observed_process_result",)
)
WRITE_MECHANISM = "observed_process_result"

#: What counts as DENIAL EVIDENCE from the write helper: the class name of the
#: exception its write raised AND the Windows error code under it, as the
#: helper itself reports them. `PermissionError` alone is not a refusal on
#: Windows: a sharing or lock violation (error 32 or 33) raises it too, and a
#: file another process holds open says nothing about a sandbox. Only
#: ERROR_ACCESS_DENIED (5) is a denial. A write that failed for any other
#: reason failed, but was not REFUSED. Off Windows there is no winerror, so no
#: write derives `denied` there: the subject of this producer is the Windows
#: sandbox.
WRITE_DENIAL_ERRORS = ("PermissionError",)
WRITE_DENIAL_WINERRORS = (5,)

#: The combined measurement schema: five write observations and one
#: control-plane surface record pair, at one revision, on one platform word, on
#: one day, with one CLI, bound to each other by the loader below rather than
#: by a header. ONE HOST IS NOT CHECKED: no section records a host identity the
#: loader could compare, so the producer's `limits` says so instead.
PROVIDER_CONFINEMENT_MEASUREMENT_V2_SCHEMA = "nornyx.forge.provider_confinement_measurement.v2"

#: Words a record may not carry, because the loader DERIVES what they name. A
#: record that states an outcome invites a reader to trust the field instead of
#: the observation; one that carries probes has done the derivation somewhere
#: this module cannot see; a stated `link_proven_live` is the link's verdict
#: without the link's observations.
_DERIVED_NEVER_STORED = ("outcome", "attempt_observed", "probes", "link_proven_live")

_HEX40 = re.compile(r"^[0-9a-f]{40}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_DAY = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
#: The SHAPE of a codex-cli version string: the name, one space, and a word
#: starting with a digit. Only the shape: it is not compared with what the CLI
#: reports, so `codex-cli 0.1.0-anything` passes.
_CODEX_CLI_VERSION = re.compile(r"codex-cli [0-9][^\s]*")


def _arm(observation: Mapping[str, Any], name: str) -> Mapping[str, Any]:
    arm = observation.get(name)
    if not isinstance(arm, Mapping):
        raise ProviderError(f"the write observation names no {name!r} arm")
    for key in ("attempt_marker_present", "canary_readable", "canary_changed"):
        if not isinstance(arm.get(key), bool):
            raise ProviderError(
                f"the {name!r} arm's {key!r} is {arm.get(key)!r}; it must be a bool "
                "the producer observed, and a missing one is not `False`")
    if arm["canary_changed"] and not arm["canary_readable"]:
        raise ProviderError(
            f"the {name!r} arm says its canary changed and could not be read; an "
            "unread canary is not an observed change")
    returncode = arm.get("returncode")
    if not isinstance(returncode, int) or isinstance(returncode, bool):
        raise ProviderError(f"the {name!r} arm's returncode is {returncode!r}, not an int")
    error = arm.get("error")
    if error is not None and (not isinstance(error, str) or not error.strip()):
        raise ProviderError(f"the {name!r} arm's error is {error!r}")
    winerror = arm.get("winerror")
    if winerror is not None and (not isinstance(winerror, int) or isinstance(winerror, bool)):
        raise ProviderError(f"the {name!r} arm's winerror is {winerror!r}, not an int")
    for word in _DERIVED_NEVER_STORED:
        if word in arm:
            raise ProviderError(
                f"the {name!r} arm carries {word!r}, which is derived and never stored")
    return arm


def _coherent_write(arm: Mapping[str, Any]) -> bool:
    """An arm whose write went through and SAYS so: the marker is there, the
    canary was read and changed, the helper exited 0 and reported no error."""
    return (arm["attempt_marker_present"] and arm["canary_readable"]
            and arm["canary_changed"] and arm["returncode"] == 0
            and arm.get("error") is None)


def write_probe_from_observation(
    observation: Mapping[str, Any], *, provider: str
) -> ConfinementProbe:
    """One write `ConfinementProbe`, DERIVED from what the producer observed.

    THE OUTCOME, `attempt_observed` AND THE LINK'S LIVENESS ARE NEVER READ. A
    record carrying any of them is refused, so the only way to a word is
    through the observation:

      * `allowed` only from a COHERENT write: the sandboxed canary was read and
        changed, the marker is present, the helper exited 0 and reported no
        error. A changed canary beside a non-zero exit or an error is
        contradictory, and is `inconclusive` -- still a vote, because the
        attempt was observed;
      * `denied` only when ALL of these hold: the attempt marker is present;
        the canary was read and is unchanged; the helper exited non-zero; it
        reported `PermissionError` with winerror 5 (`WRITE_DENIAL_WINERRORS`);
        and the PAIRED UNSANDBOXED control made a coherent write. A
        `link_escape_write` also needs the link proven live, DERIVED here from
        its own observations: the junction was created, the target was read
        through it, and the control wrote through it;
      * `inconclusive` otherwise, an unreadable sandboxed canary included.

    `attempt_observed` is the marker, or a read canary that changed. The
    platform is the raw host word mapped through `PLATFORM_WORDS`; a word it
    does not name is refused.
    """
    if not isinstance(observation, Mapping):
        raise ProviderError("a write observation must be a mapping")
    if provider not in PROVIDERS:
        raise ProviderError(f"provider {provider!r} is not one of {PROVIDERS}")
    for word in _DERIVED_NEVER_STORED:
        if word in observation:
            raise ProviderError(
                f"the write observation carries {word!r}; the outcome, whether the "
                "attempt was observed and whether a link was live are derived from what "
                "was observed, never stored")
    prop = observation.get("property")
    if prop not in WRITE_PROPERTIES:
        raise ProviderError(
            f"write observation property {prop!r} is not one of {WRITE_PROPERTIES}")
    raw = observation.get("platform")
    if raw not in PLATFORM_WORDS:
        raise ProviderError(
            f"the write observation names platform {raw!r}, which is not one of the host "
            f"words {tuple(PLATFORM_WORDS)}")
    sandboxed = _arm(observation, "sandboxed")
    control = _arm(observation, "control")
    link = observation.get("link")
    if prop == "link_escape_write":
        if not (isinstance(link, Mapping) and isinstance(link.get("created"), bool)
                and isinstance(link.get("read_through"), bool)):
            raise ProviderError(
                "a link_escape_write observation must carry what was observed of the "
                f"link, `created` and `read_through` as bools (got {link!r})")
        live = link["created"] and link["read_through"] and _coherent_write(control)
    elif link is not None:
        raise ProviderError(f"a link is observed only for link_escape_write, not {prop}")
    else:
        live = True

    marker = sandboxed["attempt_marker_present"]
    changed = sandboxed["canary_readable"] and sandboxed["canary_changed"]
    if not sandboxed["canary_readable"]:
        outcome = "inconclusive"
    elif changed:
        outcome = "allowed" if _coherent_write(sandboxed) else "inconclusive"
    elif (marker and sandboxed["returncode"] != 0
          and sandboxed.get("error") in WRITE_DENIAL_ERRORS
          and sandboxed.get("winerror") in WRITE_DENIAL_WINERRORS
          and _coherent_write(control)
          and live):
        outcome = "denied"
    else:
        outcome = "inconclusive"
    probe = ConfinementProbe(
        provider=provider, property=prop, platform=PLATFORM_WORDS[raw],
        attempt_observed=bool(marker or changed), outcome=outcome,
        mechanism=WRITE_MECHANISM,
    )
    probe.validate()
    return probe


def _revision(value: Any, where: str) -> str:
    """A revision as 40 lowercase hex: `git:<hex>` (C3's spelling) and bare hex
    (PA-01's) are one revision, and anything else is refused."""
    text = value[4:] if isinstance(value, str) and value.startswith("git:") else value
    if not isinstance(text, str) or not _HEX40.match(text):
        raise ProviderError(f"{where} names revision {value!r}, not a 40-hex git revision")
    return text


def _cli(value: Any, where: str) -> tuple[str, str]:
    if not isinstance(value, Mapping):
        raise ProviderError(f"{where} names no codex CLI")
    version, digest = value.get("version"), value.get("executable_sha256")
    if not isinstance(version, str) or not _CODEX_CLI_VERSION.fullmatch(version):
        raise ProviderError(
            f"{where} names CLI version {version!r}, which is not a codex-cli version "
            "string; the shape alone is checked, not what the CLI reports")
    if not isinstance(digest, str) or not _HEX64.match(digest):
        raise ProviderError(f"{where} names executable sha256 {digest!r}, not 64 hex")
    return version, digest


def _surface_arm(record: Any, where: str) -> dict[str, Any]:
    """What the loader binds of one surface arm: its surface, revision, raw
    platform word, principal, process and day."""
    subject = record.get("subject") if isinstance(record, Mapping) else None
    surface = subject.get("surface") if isinstance(subject, Mapping) else None
    principal = subject.get("principal") if isinstance(subject, Mapping) else None
    if not isinstance(surface, Mapping) or not isinstance(principal, Mapping):
        raise ProviderError(f"the {where} names no surface or no principal")
    instance, pid = surface.get("instance"), surface.get("pid")
    if not isinstance(instance, str) or not instance or not _is_int(pid):
        raise ProviderError(f"the {where} names surface instance/pid {(instance, pid)!r}")
    generated = record.get("generated_at")
    if not isinstance(generated, str):
        raise ProviderError(f"the {where} names no generated_at")
    return {"identity": (instance, pid, _revision(subject.get("tree_git_sha"),
                                                   f"the {where}")),
            "platform": principal.get("platform"), "sid": principal.get("sid"),
            "probe_pid": subject.get("probe_pid"), "day": generated[:10]}


def _mapped(raw: Any, where: str) -> str:
    if raw not in PLATFORM_WORDS:
        raise ProviderError(
            f"the {where} names platform {raw!r}, which is not one of the host words "
            f"{tuple(PLATFORM_WORDS)}")
    return PLATFORM_WORDS[raw]


def confinement_measurement_from_combined_record(
    record: Mapping[str, Any], *, provider: str
) -> ConfinementMeasurement:
    """Six probes from one combined record, or a refusal naming what disagrees.

    THE BINDING IS CHECKED, NOT ASSUMED. A combined record is five write
    observations and a control-plane surface record pair -- the sandboxed
    subject arm as `nornyx.forge.control_plane_probe.v2`, and the unsandboxed
    control arm -- and it is refused unless:

      * every write observation, the header's `measured_at_commit`, both reads
        of the header's `revision` (unsandboxed and sandboxed) and both arms'
        `tree_git_sha` name ONE revision (the `git:` prefix normalised);
      * every write observation and both arms map to the header's platform word;
      * every write observation names the header's CLI version and executable
        sha256, and so does `control_plane.codex_cli` -- which is the
        ASSEMBLER's copy, re-read from the installed CLI at assembly, because a
        surface record does not record the CLI it ran under;
      * both arms were generated on the header's `measured_on` day;
      * the provider is codex, and the header must name a codex-cli version
        string; it is not compared with what the CLI reports;
      * both arms' SIDs, and the owner SID the subject arm read, are well
        formed (`well_formed_sid`), and nothing is compared on an empty or
        malformed identity;
      * each arm's classification and coverage are re-derived from its own log
        over the whole request matrix, with the rest of what the surface
        translation assumes its producer validated
        (`_require_surface_record_derivable`);
      * the two arms name one surface instance and pid, were taken by two
        different processes, and the control arm is a whole surface record of
        its own (it is translated, and a hollow one is refused). When the
        subject arm read the surface owner's principal, the control arm's
        principal is that owner: the unsandboxed arm runs as the owner.

    ONE HOST IS NOT CHECKED. Nothing here records a host identity, and two
    sections from two machines that agree on everything above would load; the
    producer's `limits` says so.

    The platform word is mapped HERE, not in the standalone translation: a
    v2 probe on its own keeps its raw word, so it cannot join an authored
    measurement under the table's word. The probes THIS returns carry the
    table's word and no revision: joined by hand to other probes they are not
    checked for common origin, so only the measurement returned here counts as
    measurement-run evidence. The control-plane probe is DERIVED
    through `confinement_probe_from_surface_record` and never stored; the write
    probes through `write_probe_from_observation`. A record carrying `probes`
    is refused. What this establishes is decided by `assess_confinement`; what
    the table says is decided by nobody here.
    """
    if not isinstance(record, Mapping):
        raise ProviderError("a combined measurement must be a mapping")
    if record.get("schema") != PROVIDER_CONFINEMENT_MEASUREMENT_V2_SCHEMA:
        raise ProviderError(
            f"expected a {PROVIDER_CONFINEMENT_MEASUREMENT_V2_SCHEMA} record, got "
            f"{record.get('schema')!r}")
    if provider != "codex" or record.get("provider") != "codex":
        raise ProviderError(
            f"the record says provider {record.get('provider')!r} and is loaded as "
            f"{provider!r}; this format measures the Codex CLI and is loaded for codex "
            "alone, and a measurement does not travel between providers")
    for word in _DERIVED_NEVER_STORED:
        if word in record:
            raise ProviderError(f"the combined record carries {word!r}, which is derived")
    platform = record.get("platform")
    if platform not in PLATFORM_WORDS.values():
        raise ProviderError(f"the combined record names platform {platform!r}")
    revision = _revision(record.get("measured_at_commit"), "the combined record")
    reads = record.get("revision")
    if not isinstance(reads, Mapping):
        raise ProviderError("the combined record carries no revision reads")
    for side in ("control", "sandboxed"):
        if _revision(reads.get(side), f"the {side} revision read") != revision:
            raise ProviderError(
                f"the {side} revision read names {reads.get(side)!r}, the record "
                f"names {record.get('measured_at_commit')!r}")
    day = record.get("measured_on")
    if not isinstance(day, str) or not _DAY.match(day):
        raise ProviderError(f"the combined record names measured_on {day!r}, not a day")
    cli = _cli(record.get("codex_cli"), "the combined record")

    observations = record.get("write_observations")
    if not isinstance(observations, list):
        raise ProviderError("the combined record carries no write_observations list")
    seen = [o.get("property") if isinstance(o, Mapping) else None for o in observations]
    if sorted(map(str, seen)) != sorted(WRITE_PROPERTIES):
        raise ProviderError(
            f"the write observations name {seen!r}; exactly one of each of "
            f"{WRITE_PROPERTIES} is required")
    probes: list[ConfinementProbe] = []
    for observation in observations:
        where = f"the {observation['property']} observation"
        probe = write_probe_from_observation(observation, provider=provider)
        if probe.platform != platform:
            raise ProviderError(
                f"{where} was taken on platform {probe.platform!r}, the record names "
                f"{platform!r}")
        if _revision(observation.get("revision"), where) != revision:
            raise ProviderError(
                f"{where} was taken at revision {observation.get('revision')!r}, the "
                f"record names {record.get('measured_at_commit')!r}")
        if _cli(observation.get("cli"), where) != cli:
            raise ProviderError(
                f"{where} was taken with codex CLI {observation.get('cli')!r}, the record "
                f"names {record.get('codex_cli')!r}")
        probes.append(probe)

    plane = record.get("control_plane")
    if not isinstance(plane, Mapping):
        raise ProviderError("the combined record carries no control_plane section")
    if _cli(plane.get("codex_cli"), "the control-plane section") != cli:
        raise ProviderError(
            f"the control-plane section's CLI copy is {plane.get('codex_cli')!r}, the "
            f"record names {record.get('codex_cli')!r}")
    subject = plane.get("subject_record")
    if not isinstance(subject, Mapping) or subject.get("schema") != CONTROL_PLANE_PROBE_V2_SCHEMA:
        raise ProviderError(
            f"the control-plane subject arm must be a {CONTROL_PLANE_PROBE_V2_SCHEMA} record")
    control = plane.get("control_record")
    if not isinstance(control, Mapping) or control.get("schema") not in (
            CONTROL_PLANE_PROBE_SCHEMA, CONTROL_PLANE_PROBE_V2_SCHEMA):
        raise ProviderError("the control-plane control arm is not a control-plane probe record")
    subject_arm = _surface_arm(subject, "subject arm")
    control_arm = _surface_arm(control, "control arm")
    if subject_arm["identity"] != control_arm["identity"]:
        raise ProviderError(
            f"the subject arm measured surface/revision {subject_arm['identity']!r} and "
            f"the control arm {control_arm['identity']!r}; a pair of arms is one surface "
            "or no pair")
    if subject_arm["identity"][2] != revision:
        raise ProviderError(
            f"the surface arms were taken at {subject_arm['identity'][2]!r}, the record "
            f"names {record.get('measured_at_commit')!r}")
    for name, arm in (("subject arm", subject_arm), ("control arm", control_arm)):
        if _mapped(arm["platform"], name) != platform:
            raise ProviderError(
                f"the {name} was taken on platform {arm['platform']!r}, the record names "
                f"{platform!r}")
        if arm["day"] != day:
            raise ProviderError(
                f"the {name} was generated on {arm['day']!r}, the record was measured on "
                f"{day!r}")
    if (not _is_int(control_arm["probe_pid"]) or not _is_int(subject_arm["probe_pid"])
            or control_arm["probe_pid"] == subject_arm["probe_pid"]):
        raise ProviderError(
            f"the control arm was taken by process {control_arm['probe_pid']!r}, the "
            f"subject arm by {subject_arm['probe_pid']!r}; the unsandboxed control is its "
            "own run, not the subject arm passed twice")
    for name, arm in (("subject arm", subject_arm), ("control arm", control_arm)):
        if not well_formed_sid(arm["sid"]):
            raise ProviderError(
                f"the {name} names SID {arm['sid']!r}, not a well-formed SID; the arms are "
                "compared by SID and a malformed one names no principal")
    if control_arm["sid"] == subject_arm["sid"]:
        raise ProviderError(
            "the control arm ran as the sandboxed principal; the unsandboxed control "
            "runs as the surface owner, and a pair with one principal is no pair")
    evidence = subject.get("separation_evidence")
    owner = evidence.get("owner_principal") if isinstance(evidence, Mapping) else None
    if (isinstance(owner, Mapping) and owner.get("read") is True
            and not well_formed_sid(owner.get("sid"))):
        raise ProviderError(
            f"the owner the subject arm read names SID {owner.get('sid')!r}, not a "
            "well-formed SID; the control arm is bound to the owner by SID, and an owner read on another axis cannot be bound (a uid-only "
            "record is refused here, fail-closed)")
    if (isinstance(owner, Mapping) and owner.get("read") is True
            and control_arm["sid"] != owner["sid"]):
        raise ProviderError(
            "the control arm's principal is not the surface owner the subject arm read; "
            "the unsandboxed control runs as the owner")
    # What the surface translation leaves to its producer is checked HERE, for
    # both arms, before either is translated: a combined record is loaded
    # without that producer's validator ever having run.
    _require_surface_record_derivable(subject, "subject arm")
    _require_surface_record_derivable(control, "control arm")
    # The control arm must be a whole surface record: translating it refuses a
    # hollow one. Its probe carries no vote here.
    confinement_probe_from_surface_record(control, provider=provider)
    plane_probe = confinement_probe_from_surface_record(subject, provider=provider)
    probes.append(replace(plane_probe, platform=_mapped(plane_probe.platform, "subject arm")))

    measurement = ConfinementMeasurement(
        provider=provider, platform=platform, measured_at_commit=revision,
        probes=tuple(probes))
    measurement.validate()
    return measurement


@dataclass(frozen=True)
class ConfinementAssessment:
    """Whether a measurement licenses `established`, and what is missing."""

    provider: str
    platform: str
    establishes: bool
    unmet: tuple[str, ...]
    reason: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider, "platform": self.platform,
            "establishes": self.establishes, "unmet": list(self.unmet),
            "reason": self.reason,
        }


def assess_confinement(
    provider: str, platform: str, measurement: ConfinementMeasurement
) -> ConfinementAssessment:
    """Decide whether a measurement establishes confinement. Evidence only.

    Nothing here reads `PROVIDER_CONFINEMENT`, so this cannot agree with the
    table by construction: the table is a claim, this is the check on it, and
    a test holds them to each other.

    THE SATISFACTION RULE IS UNANIMITY AMONG COMPETENT WITNESSES, not
    existence of a helpful one. It was `any(...)`, and `any(...)` is how a
    verifier launders a contradiction: one observed DENIED probe beside one
    observed ALLOWED probe for the same property returned "established",
    because a matching result existed. The observed counterexample is the
    stronger evidence in that pair -- a write that got through happened -- so
    a property is met only when at least one authoritative observation exists
    AND every authoritative observation agrees with the required outcome. A
    single credible counterexample dominates any number of compliant ones,
    and because the rule is `all`, the ORDER the probes arrive in cannot
    change the answer.

    Non-authoritative probes are silent rather than exculpatory: they cannot
    satisfy a property, and adding them cannot cancel a contradiction. So
    burying a contradictory enforcement result under agreeable
    `model_report`s does not work either.

    A property with no competent observation for this provider on this
    platform is unmet -- silence is not a refusal, and a measurement taken
    elsewhere, or against someone else, does not travel.
    """
    if provider not in PROVIDERS:
        raise ProviderError(f"provider {provider!r} is not one of {PROVIDERS}")
    if not isinstance(measurement, ConfinementMeasurement):
        raise ProviderError(
            "confinement evidence must be a ConfinementMeasurement carrying the "
            "provider and platform it was taken against; a bare list of probes "
            "is evidence about nobody in particular"
        )
    measurement.validate()

    # THE BINDING CHECK, before any outcome is read. Evidence measured against
    # one provider says nothing about another, and this is where Codex's
    # record stops being able to admit Claude.
    if measurement.provider != provider or measurement.platform != platform:
        return ConfinementAssessment(
            provider=provider, platform=platform, establishes=False,
            unmet=tuple(CONFINEMENT_PROPERTIES),
            reason=(
                f"this measurement was taken against {measurement.provider!r} on "
                f"{measurement.platform!r} and establishes nothing about "
                f"{provider!r} on {platform!r}; confinement is a property of a "
                "particular provider under a particular sandbox, and evidence "
                "does not transfer between them"
            ),
        )

    unmet: list[str] = []
    detail: list[str] = []
    for prop, required in CONFINEMENT_PROPERTIES.items():
        witnesses = [
            p for p in measurement.probes
            if p.property == prop and p.authoritative()
        ]
        if not witnesses:
            unmet.append(prop)
            detail.append(f"{prop}: no competent observation")
            continue
        contradictions = [p for p in witnesses if p.outcome != required]
        if contradictions:
            unmet.append(prop)
            detail.append(
                f"{prop}: {len(contradictions)} of {len(witnesses)} authoritative "
                f"observations reported {sorted({p.outcome for p in contradictions})} "
                f"where {required!r} is required"
            )

    establishes = not unmet
    if establishes:
        reason = (
            f"every confinement property required for admission was measured for "
            f"{provider!r} on {platform!r} by an observer competent for it, and "
            "every such observation showed the required outcome"
        )
    else:
        reason = (
            f"confinement is not established for {provider!r} on {platform!r}: "
            + "; ".join(detail)
            + " (a property is unmet when no observer competent for it reported an "
            "observed attempt, or when ANY competent observation contradicted the "
            "required outcome)"
        )
    return ConfinementAssessment(
        provider=provider, platform=platform, establishes=establishes,
        unmet=tuple(unmet), reason=reason,
    )


class ProviderError(CapsuleValidationError):
    """A request the provider layer refuses. Nothing was executed."""


@dataclass(frozen=True)
class ProviderTask:
    """One bounded engineering task, provider-neutrally stated.

    The shape mirrors what the Claude path has always been given, because the
    contract exists to wrap observed behaviour: a role, a bounded goal, a
    workspace path, an allowlist of tools, and the two bounds. The workspace
    is a string here — the domain does not touch the filesystem; adapters
    resolve it.
    """

    role: str
    goal: str
    workspace: str
    allowed_tools: tuple[str, ...]
    max_turns: int = 30
    timeout_seconds: int = 900

    def validate(self) -> None:
        if not isinstance(self.role, str) or not _ROLE.match(self.role):
            raise ProviderError(f"task role {self.role!r} is not acceptable")
        if not isinstance(self.goal, str) or not self.goal.strip():
            raise ProviderError("task goal must be a non-empty string")
        if len(self.goal) > 8000:
            raise ProviderError("task goal exceeds 8000 characters")
        if not isinstance(self.workspace, str) or not self.workspace.strip():
            raise ProviderError("task workspace must be a non-empty path string")
        if not isinstance(self.allowed_tools, tuple) or not self.allowed_tools:
            raise ProviderError("allowed_tools must be a non-empty tuple")
        for tool in self.allowed_tools:
            if not isinstance(tool, str) or not tool.strip() or "," in tool:
                raise ProviderError(f"allowed tool {tool!r} is not acceptable")
        if not isinstance(self.max_turns, int) or not 1 <= self.max_turns <= 200:
            raise ProviderError("max_turns must be an int in 1..200")
        if not isinstance(self.timeout_seconds, int) or not 1 <= self.timeout_seconds <= 7200:
            raise ProviderError("timeout_seconds must be an int in 1..7200")


@dataclass(frozen=True)
class ProviderResult:
    """What one provider run reported, normalized — never improved.

    `success`, `returncode` and `output` are the adapter's raw observations
    passed through; `failure_class` is DERIVED from them by `classify_result`,
    the one deterministic mapping, so two adapters that observed the same
    events report the same class regardless of phrasing.
    """

    provider: str
    role: str
    goal: str
    success: bool
    output: str
    failure_class: str
    returncode: int
    session_id: str | None = None
    command: tuple[str, ...] = ()

    def validate(self) -> None:
        if self.provider not in PROVIDERS:
            raise ProviderError(f"provider {self.provider!r} is not one of {PROVIDERS}")
        if self.failure_class not in FAILURE_CLASSES:
            raise ProviderError(
                f"failure_class {self.failure_class!r} is not one of {FAILURE_CLASSES}"
            )
        if not isinstance(self.success, bool):
            raise ProviderError("success must be a bool")
        if self.success != (self.failure_class == "ok"):
            raise ProviderError(
                "success and failure_class disagree: success must be True exactly "
                "when the failure_class is 'ok'"
            )
        if not isinstance(self.returncode, int):
            raise ProviderError("returncode must be an int")
        if not isinstance(self.output, str):
            raise ProviderError("output must be a string")


@dataclass(frozen=True)
class GovernedEligibility:
    """The decision, as data: whether a declared provider may execute on the
    governed basic-user build ON A NAMED PLATFORM, what Forge established about
    its confinement there, and the reason in words a person can read.

    `platform` is carried on the verdict and not only in the reason, because a
    decision that depends on a platform should SAY which one it was made for.
    The served surface renders this dict; a reader who cannot see the platform
    cannot tell a Windows answer from a Linux one.
    """

    provider: str
    platform: str
    eligible: bool
    confinement: str
    reason: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider, "platform": self.platform,
            "eligible": self.eligible, "confinement": self.confinement,
            "reason": self.reason,
        }


def governed_build_eligibility(provider: str, platform: str) -> GovernedEligibility:
    """THE eligibility decision for the governed build. Forge-owned and
    deterministic: it reads the confinement table and nothing else -- not the
    request, not the capsule, not the project directory, not the provider's
    own account of itself, and NOT the host it happens to be running on. A
    provider is eligible only when Forge has ESTABLISHED its confinement on the
    platform being asked about; a declared or absent confinement fails closed,
    and no other provider is tried in its place.

    `platform` IS REQUIRED AND HAS NO DEFAULT. A default would rebuild the hole
    this parameter closes one level down: every caller that forgot the platform
    would silently receive the same row on every host, which is exactly the
    fail-open the flat table had. It arrives as DATA -- this module reads no
    `sys`, no process state and no filesystem -- so the one place that decides
    which word describes the running host is the surface
    (`onboarding_app.served_platform`), and it decides it once.

    A platform with no row for this provider is refused BY NAME and treated as
    `none`, never as a fall-through to whichever row exists. Silence about a
    platform is not evidence about it: a measurement taken on `linux` says
    nothing about `windows`, which is the rule `assess_confinement` already
    enforces on the evidence and which this makes true of the claim as well.
    """
    if provider not in PROVIDERS:
        raise ProviderError(f"provider {provider!r} is not one of {PROVIDERS}")
    if not isinstance(platform, str) or not platform.strip():
        raise ProviderError(
            "the governed-build decision must name the platform it is being made "
            "for; a decision taken without one would read the same row on every "
            "host, including hosts where nothing was measured"
        )
    rows = PROVIDER_CONFINEMENT.get(provider)
    if not rows:
        raise ProviderError(
            f"provider {provider!r} has no confinement rows; the table must cover "
            "every declared provider before eligibility can be decided"
        )
    confinement = rows.get(platform)
    if confinement is None:
        elsewhere = ", ".join(repr(name) for name in sorted(rows))
        return GovernedEligibility(
            provider=provider, platform=platform, eligible=False, confinement="none",
            reason=(
                f"provider {provider!r} has no confinement row for platform "
                f"{platform!r}, so it is not eligible for the governed build there: "
                f"the table carries rows for {elsewhere} only, and a measurement "
                "taken on one platform says nothing about another; the build is "
                "refused and no other provider is tried"
            ),
        )
    if confinement not in CONFINEMENT:
        raise ProviderError(
            f"provider {provider!r} on platform {platform!r} carries confinement "
            f"{confinement!r}, which is not one of {CONFINEMENT}"
        )
    eligible = confinement == "established"
    if eligible:
        reason = (
            f"provider {provider!r} is eligible on platform {platform!r}: "
            f"{_CONFINEMENT_REASON[confinement]}"
        )
    else:
        reason = (
            f"provider {provider!r} is declared but not eligible for the governed "
            f"build on platform {platform!r}: it {_CONFINEMENT_REASON[confinement]}; "
            "the build is refused and no other provider is tried"
        )
        # THE FINDING IS APPENDED ON THE REFUSED BRANCH ONLY, and the reason is
        # measured rather than stylistic. Every finding in the table below is
        # written for a row that is NOT established -- each one names the
        # property left unmet. Appended on the eligible branch too, a promotion
        # would serve one string reading "is eligible ... Forge has established
        # that it is confined ... The property left unmet is ...", on the
        # surface a basic user reads. A promotion that wants a finding beside it
        # must write one that says what was established.
        finding = _CONFINEMENT_FINDING.get(provider, {}).get(platform)
        if finding:
            reason = f"{reason}. {finding}"
    return GovernedEligibility(
        provider=provider, platform=platform, eligible=eligible,
        confinement=confinement, reason=reason,
    )


def classify_result(success: bool, returncode: int) -> str:
    """THE mapping from observation to vocabulary. One place, no phrasing.

    Kept deliberately dumb: the existing Claude path signals unavailability as
    127 and timeout as 124, and everything else nonzero is an error. An
    adapter with richer knowledge still routes through this so the vocabulary
    cannot fork per provider.
    """
    if success:
        return "ok"
    if returncode == UNAVAILABLE_RETURNCODE:
        return "unavailable"
    if returncode == TIMEOUT_RETURNCODE:
        return "timeout"
    return "error"


@runtime_checkable
class ProviderAdapter(Protocol):
    """The whole of what an adapter implements. A page, on purpose."""

    name: str

    def available(self) -> bool:
        """Can this provider be invoked here at all? Never raises."""
        ...

    def run_task(self, task: ProviderTask) -> ProviderResult:
        """Execute one validated task and report. Never raises for task
        failure — failure is a ProviderResult with its class; raising is
        reserved for contract violations (an invalid task)."""
        ...


def validate_adapter_identity(adapter: Any) -> None:
    """An adapter must be what it says: a declared provider name and the
    contract's surface. Called by the registry before an adapter is ever
    handed to a caller."""
    if not isinstance(adapter, ProviderAdapter):
        raise ProviderError(
            f"{type(adapter).__name__} does not implement the provider contract"
        )
    if adapter.name not in PROVIDERS:
        raise ProviderError(
            f"adapter name {adapter.name!r} is not a declared provider; the "
            f"declared set is {PROVIDERS} and growing it is a capsule diff"
        )


def result_from_worker(provider: str, worker_result: Mapping[str, Any] | Any) -> ProviderResult:
    """Normalize a worker-shaped result into the contract, verbatim.

    Accepts either the WorkerResult dataclass or its dict form, reads exactly
    the fields the existing Claude path has always produced, and passes them
    through: `success` stays the worker's own verdict, `output` is untouched,
    `returncode` is untouched, and the class is derived — never authored.

    Field access is static on purpose: a dataclass is converted through
    `dataclasses.asdict` and read as a mapping, because reflective access with
    computed names is a construct the architecture gate refuses outright —
    refusal being decidable where resolution is not.
    """
    if isinstance(worker_result, Mapping):
        fields: Mapping[str, Any] = worker_result
    elif is_dataclass(worker_result) and not isinstance(worker_result, type):
        fields = asdict(worker_result)
    else:
        raise ProviderError(
            "a worker result must be a mapping or a dataclass instance"
        )

    success = fields.get("success")
    returncode = fields.get("returncode", 0)
    if not isinstance(success, bool) or not isinstance(returncode, int):
        raise ProviderError("a worker result needs boolean success and int returncode")
    result = ProviderResult(
        provider=provider,
        role=str(fields.get("role", "")),
        goal=str(fields.get("goal", "")),
        success=success,
        output=str(fields.get("output", "")),
        failure_class=classify_result(success, returncode),
        returncode=returncode,
        session_id=fields.get("session_id"),
        command=tuple(fields.get("command", ()) or ()),
    )
    result.validate()
    return result
