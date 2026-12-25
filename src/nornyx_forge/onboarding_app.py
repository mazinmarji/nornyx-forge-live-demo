"""Forge's own onboarding surface: the capsule's authority rules, served.

WHAT THIS IS FOR. A basic user describes what they need in ordinary
language, watches it enter the project capsule as a PROPOSAL, confirms it
as a human, selects a provider, derives the BRD, confirms the scope, starts
the governed build, reads the business-language rendering of what governs
the project, and -- when the recorded evidence licenses it -- marks the
project ready, all through a local web page, never a terminal. This module
is that surface, and it adds NO authority logic of its own: every refusal a
route returns is the capsule's, the Experience Contract's, the journey
mapping's or the renderer's, passed through with its exact reason.

The corrections this surface exists to honor, stated as route behaviour:

  * C2 — model output enters only as proposed, schema-validated deltas:
    the proposal route accepts any actor kind and the capsule validates the
    value at the door; nothing a proposal contains reaches the
    authoritative region here.
  * C1 — the governance route serves ONLY the deterministic renderer's
    output, produced through its round-trip guard, so what the user reads
    is provably the contract's projection and never free prose. It serves
    two kinds of contract and keeps them apart: Forge's own, packaged with
    it, and the project's, generated from the capsule's confirmed region
    (A-059).
  * C4 — persistence is the git-backed capsule store; no route knows git
    exists.
  * Honest state — absent lifecycle state is reported as recorded absence,
    and a capsule whose digest chain disagrees with its content is reported
    as the tamper finding it is, not blurred into an empty page.

THE LIFECYCLE IS THE EXPERIENCE CONTRACT'S, PROJECTED. The journey routes
offer a person semantic actions -- start tracking, confirm the scope, start
the build, retry, mark ready -- and `experience_journey` maps each onto the
one canonical transition it names. No route takes a stage from the client.
The build thread records BUILD -> TEST -> GOVERN as the system actor, from
the translated flow result and nothing else, and stops there: READY is a
human act, offered only when the persisted GOVERN evidence would satisfy
the contract, and refused by the contract otherwise. What the page shows
is read back from the persisted lifecycle on every refresh; a JavaScript
variable never decides a stage.

THE PROVIDER'S WRITABLE PATH, and the boundary against it. The build hands
the project directory to an untrusted engineering provider as a writable
workspace, and the capsule store lives inside it. Measured at 47bd370: a
worker that rewrote experience.json and recomputed its final chain link had
its forged READY rendered by /api/state mid-build, persisted, and read back
after a restart; committing the forgery inside the store's repository left a
clean tree and changed nothing. So authority is never taken from disk while a
build runs -- every read is served from the state Forge itself sealed when
the build began, and every write is refused until the build ends -- and
when the flow returns, the store is checked against Forge's seal (revision,
working tree, exact bytes) BEFORE its result is translated. A store that no
longer matches its seal is restored to the sealed authority and the build is
recorded as a failure that says so; the provider's result is not consulted.
Around a build, and only there, the record goes further and attributes the
movement to the provider: the directory was handed to it as a writable
workspace for exactly that interval, which is a basis, though still an
attribution rather than a measurement (A-022 records it as such). The same
seal check runs on every load AT REST, and there that basis does not exist:
nothing establishes who wrote, and a Forge process that died between its own
commit and its own seal produces the identical finding. So a forgery left
behind for a later process is refused there too -- as the TAMPERED finding,
reported on every route, naming the revision and byte differences and no
actor at all -- until a person restores the sealed authority through one
explicit action. The seal is Forge-owned persistence outside the project;
its own bound is stated in capsule_store. Beside the seal's currency -- which
is unchanged, and still `not_independently_anchored` -- the surface reports a
separate `continuity` field: `"process"` means only that no load through THIS
APPLICATION INSTANCE has found a seal other than the one this instance last
wrote or verified, and
`held_since` names the interval. A fresh `create_app` resets it -- on the
shipped path that means a restart, which is
a same-user act -- so it raises the cost of a wholesale rollback rather than
closing it. A-029 states the limit and the instance boundary; nothing here
claims the store is the
latest thing Forge ever wrote.

DECLARED IS NOT ELIGIBLE. Before a build is allowed to start, the surface
asks the Provider Contract's `governed_build_eligibility` whether the
confirmed provider may execute on the governed path at all. The answer is
Forge-owned data about what Forge has established of the provider's
confinement; it is never read from the request, the capsule, the project
directory or the provider. The question is asked FOR A PLATFORM: confinement is
a property of a provider under a particular operating system, and a measurement
taken on one says nothing about another, so the surface derives this host's word
once (`served_platform`) and hands it to the decision, which refuses a platform
it has no row for by name rather than falling through to one it does.
Today neither declared provider is eligible, so
the governed build refuses -- explicitly, before the lifecycle moves and
before any flow is constructed, with no fallback to another provider and no
change of execution mode -- and the page says why. The injectable seam that
replaces provider execution in tests carries its own eligibility, because
the deterministic flow it installs executes no provider.

THE TRUST BOUNDARY, disclosed rather than implied: this surface runs
locally for one person, like the CLI it sits beside. The actor on each
request is taken verbatim from the request and judged by the capsule's
KIND rule; the surface does not authenticate humans, and it also never
upgrades an actor — a client that says it is a model is refused exactly
where a model must be refused. No claim of authenticating a person is made
anywhere on this surface, nor on the operational routes a launcher attaches to
it, and that now holds LITERALLY rather than by module boundary: one attached
route used to return a sentence claiming otherwise, and A-030 records why the
sentence was wrong and what would be needed to earn it. THREE ROUTES HERE
OUTLIVED THAT REPAIR BY ONE SYNONYM -- retry, restore and build answered a
non-human declaration with "<what> is a human act on this surface", which
asserts of the ACT the thing this paragraph says is never asserted of the
caller. They now refuse in the stop route's words, and A-030 records why "human
act" was narrowed rather than exempted.

WHAT THE KIND RULE ACTUALLY BUYS, said once here so no route has to imply
more. It DECLINES an actor that honestly declares itself non-human. It
establishes nothing about one that declares itself human, so it filters
exactly the callers that were never the threat. The admission to every
authority-moving route is the per-run bearer (A-027), which bounds the caller
to this run, this computer and this logged-in user — and to nothing narrower.
Distinguishing a person from a program running as that same user needs an
authority outside the same-user domain, which is external authority this
repository may not create, adopt, infer or backdate. That is the limit, not a
gap awaiting a later slice's login screen.

`layer.application`, following the forge_cli precedent: this module
composes the capsule domain, the store adapter, the journey mapping and
the renderer — it is declared for that composition, not for the FastAPI
decorators sitting on top of it. It starts no process; serving it is the launcher's job.
"""

from __future__ import annotations

import hashlib
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

import yaml
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from .brd_authoring import (
    BrdAuthoringError,
    brd_from_capsule,
    contract_from_capsule,
    proposal_entry_refusal,
)
from .capsule import (
    PROVIDERS,
    REQUIREMENT_NUMBER_LIMIT,
    Actor,
    CapsuleError,
    CapsuleTamperError,
    CapsuleValidationError,
    confirm,
    create_document,
    propose,
    reject,
)
from .capsule_store import (
    AuthoritySnapshot,
    CapsuleSealError,
    CapsuleSealMissing,
    CapsuleSealReplaced,
    CapsuleStore,
    CapsuleStoreError,
    ExperienceStateAbsent,
    ProcessWitness,
)
from .control_plane_session import (
    BAD_SHAPE,
    NONCE_INVALID,
    REDEEM_PATH,
    ControlPlaneSession,
    SessionGate,
)
from .experience import fail as fail_lifecycle
from .experience_journey import (
    SYSTEM_ACTOR,
    BrdState,
    JourneyRefusal,
    begin_build,
    build_brd_refusal,
    build_error,
    build_outcome,
    confirm_scope,
    journey_view,
    mark_ready,
    retry_after_failure,
    start_tracking,
)
from .experience_sharing import sharing_preview
from .governance_rendering import RenderingError, verify_round_trip
from .journey_receipt import measure_brd
from .plain_reasons import eligibility_summary
from .produced_app_handoff import ManifestIssue, issue_manifest
from .provider_contract import PLATFORM_WORDS, GovernedEligibility, governed_build_eligibility
from .source_provenance import provenance_report

#: THE ONE PLACE THAT DECIDES WHICH PLATFORM WORD DESCRIBES THIS HOST.
#:
#: The Provider Contract's confinement table is keyed provider -> platform, and
#: the decision takes the platform as DATA so the contract can stay a pure
#: domain module that reads no `sys`, no process state and no filesystem. That
#: makes the derivation a surface concern, and a derivation that happened in
#: two places would be two answers waiting to disagree -- which is the shape of
#: the defect the platform axis exists to close, one level up.
#:
#: `windows` is the authored word, matching `codex_confinement_measurement.json`
#: and the table. It is deliberately NOT `sys.platform`'s `win32`: the
#: repository carries both spellings, and a test holds them apart so a decision
#: cannot come to rest on whichever file was edited first.
#:
#: The MAPPING is `provider_contract.PLATFORM_WORDS`, imported above and named
#: here so this module's readers find it where they always have. It moved into
#: the contract (A-071) because the combined-measurement loader maps every
#: section of a combined record through the same table -- a STANDALONE v2
#: record's word is not mapped -- and one derivation in two places is the
#: defect this comment exists to prevent. What stays here is the one read of
#: THIS host's word, below.


def served_platform() -> str:
    """The platform word this host's governed-build decision is made for.

    An unrecognised host FAILS CLOSED rather than guessing: it gets a word that
    has no row in any provider's table, so `governed_build_eligibility` refuses
    it by name instead of falling through to whichever row exists. The word
    carries the raw `sys.platform` so the refusal a reader sees names the host
    it actually refused.
    """
    return PLATFORM_WORDS.get(sys.platform, f"unsupported:{sys.platform}")


#: The honest words for lifecycle state that does not exist. A surface that
#: invented a starting stage here would be reporting a workflow position
#: nobody ever recorded.
EXPERIENCE_ABSENT = {
    "status": "absent",
    "detail": "no lifecycle state has been recorded for this project yet",
}

_NO_PROJECT = "no project exists; create one first"
_SEALED = (
    "a build is running; the project's authority is sealed until it completes, "
    "and nothing written meanwhile is trusted"
)
_NO_LIFECYCLE = (
    "no lifecycle is recorded for this project; start tracking it first -- "
    "nothing about its history is inferred"
)

#: The governance route's project section for a project that does not exist:
#: Forge's own contracts are still served, and no project contract is invented.
PROJECT_CONTRACT_ABSENT = {
    "status": "absent",
    "detail": "no project exists yet, so no project contract has been generated",
}

#: What a project contract IS, served beside it. Forge generates it from the
#: person's confirmed words; generating it approves, authorizes and enforces
#: nothing, and the page must not let it read as if it did (A-059).
PROJECT_CONTRACT_STANDING = (
    "Generated by Forge from your confirmed intent and requirements: the "
    "contract a build of this project generates from them. It is not a human "
    "approval, not production authority and not enforced at runtime."
)

#: A flow that raised returned nothing; distinguished from a flow that
#: returned `None`, which is a completed call with an unusable result and
#: is judged by the translator rather than reported as a crash.
_NOT_RETURNED = object()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace(
        "+00:00", "Z"
    )


class ActorPayload(BaseModel):
    kind: str
    ident: str

    def to_actor(self) -> Actor:
        return Actor(kind=self.kind, ident=self.ident)


class ProjectPayload(BaseModel):
    project_id: str
    project_name: str
    actor: ActorPayload


class ProposalPayload(BaseModel):
    field: str
    value: Any
    actor: ActorPayload


class ResolvePayload(BaseModel):
    actor: ActorPayload


class RedeemPayload(BaseModel):
    nonce: str


def _refusal(error: CapsuleError) -> JSONResponse:
    """The capsule's refusals, passed through with their kind and reason.

    Validation refusals are the client's shape being wrong (422); transition
    refusals are the authority and state rules speaking (409); a tamper
    finding is named as such and carried on the same conflict status rather
    than dressed up as a server fault — the server is fine, the record is
    not.
    """
    if isinstance(error, CapsuleValidationError):
        return JSONResponse(status_code=422, content={"refused": str(error)})
    if isinstance(error, CapsuleSealError):
        return JSONResponse(status_code=409, content={
            "refused": str(error), "finding": "TAMPERED",
            "problems": error.problems, "restorable": True,
        })
    if isinstance(error, CapsuleSealMissing):
        return JSONResponse(status_code=409, content={
            "refused": str(error), "finding": "TAMPERED",
            "anchor": "missing", "restorable": False,
        })
    if isinstance(error, CapsuleTamperError):
        return JSONResponse(
            status_code=409, content={"refused": str(error), "finding": "TAMPERED"}
        )
    return JSONResponse(status_code=409, content={"refused": str(error)})


def _refused(reason: str) -> JSONResponse:
    return JSONResponse(status_code=409, content={"refused": reason})


def _project_contract(document: Mapping[str, Any] | None) -> dict[str, Any]:
    """The governance route's section for the project's own contract.

    `document` is verified authority -- the store's load, or the authority a
    running build sealed -- or None when no project exists. Four statuses, and
    only `derived` carries a view: a capsule that cannot yet yield a BRD is
    `unavailable`, and a contract the guarded renderer cannot carry is
    `refused`, never shown in part. The view is the renderer's output for the
    contract `contract_from_capsule` generates, so it is the projection of
    exactly the contract a build of this capsule writes (A-059).
    """
    if document is None:
        return dict(PROJECT_CONTRACT_ABSENT)
    try:
        text = contract_from_capsule(document)
    except BrdAuthoringError as error:
        return {"status": "unavailable", "refused": str(error)}
    except UnicodeError:
        return {"status": "refused",
                "refused": "the confirmed text cannot be encoded as UTF-8, so no "
                           "contract can be generated from it"}
    try:
        contract = yaml.safe_load(text)
        view = verify_round_trip(contract)
    except (RenderingError, yaml.YAMLError) as error:
        return {"status": "refused",
                "refused": f"the project contract cannot be shown in this view: {error}"}
    return {
        "status": "derived",
        "capsule_digest": document["digest_chain"][-1],
        "contract_digest": "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "goals": [goal["id"] for goal in contract["goals"]],
        "standing": PROJECT_CONTRACT_STANDING,
        "view": view,
    }


def _human_act(payload: ResolvePayload, what: str) -> Actor | JSONResponse:
    """DECLINE an actor that declares itself non-human. That is the whole of
    what this does, and it is deliberately narrower than the name reads.

    A request claiming any other kind is refused here by name, before any
    contract is consulted -- and where the contract is stricter still (CONFIRM,
    READY admit only a human), the contract's refusal is returned as well, in
    its own words. What this does NOT do is establish that the caller is a
    person: `payload.actor.kind` is request-body text and `validate()` only
    asks that it names one of three closed kinds, so a caller that declares
    `human` passes here whatever it is. The admission to any of these routes is
    the per-run bearer the session gate applied before this function was
    reached (A-027); the kind check preserves the never-upgrade-an-actor
    posture on top of it and authenticates nobody. A-030 states the limit and
    what closing it would require.

    WHAT THE REFUSAL SAYS, and why it changed. It used to end "<what> is a human
    act on this surface", which is the retired stop-route claim one synonym
    away: it tells the caller that the act it just declined IS a human one,
    which is the thing nothing here establishes. The stop route's refusal was
    narrowed first and this one was left standing, so three live routes went on
    speaking the claim while its DOCSTRING twin had been repaired -- the inverse
    of the priority this docstring argues for. It now says what the stop route's
    says, in the same words and for the same reasons: the session holder is what
    the composition establishes, the declared kind is what was refused, and the
    limit is stated in the body rather than left to a register the caller will
    never read."""
    actor = payload.actor.to_actor()
    try:
        actor.validate()
    except CapsuleError as error:
        return _refusal(error)
    if actor.kind != "human":
        return _refused(
            f"{what} is accepted only from the holder of this run's session, "
            f"on this computer; this request declared a {actor.kind} actor. "
            "Forge does not verify that a person, rather than a program "
            "running as the same user, sent it"
        )
    return actor


def create_app(
    capsule_root: Path,
    contracts_dir: Path,
    clock: Callable[[], str] | None = None,
    flow_factory: Callable[..., Any] | None = None,
    *,
    seal_dir: Path,
    eligibility: Callable[[str, str], GovernedEligibility] = governed_build_eligibility,
    platform: str | None = None,
) -> FastAPI:
    """The onboarding application over one capsule store and one contract set.

    `flow_factory` is the injectable seam for the build trigger, defaulting
    to the real `DevelopmentFlow`; tests capture it, the shipped surface
    runs the real flow. `seal_dir` is where Forge keeps the store's seal:
    a directory outside the project, chosen by the caller and never derived
    here, because a seal inside the provider's workspace would seal nothing.
    `eligibility` decides whether the confirmed provider may execute on the
    governed build; the default is the Provider Contract's own decision and
    the shipped surface passes nothing else. A test that installs a
    deterministic flow at `flow_factory` passes its own, because that flow
    executes no provider. `platform` is the word that decision is made FOR,
    defaulting to this host's; it is a parameter rather than a lookup at the
    call site so a test can prove the surface serves the platform it was built
    with instead of hard-coding one.
    """
    root = Path(capsule_root)
    contracts = Path(contracts_dir)
    seals = Path(seal_dir)
    at = clock if clock is not None else _now_iso
    platform_word = served_platform() if platform is None else platform
    if flow_factory is None:
        from .development_flow import DevelopmentFlow
        flow_factory = DevelopmentFlow
    # THE DOCS ROUTES ARE OFF. FastAPI's defaults serve /openapi.json, /docs,
    # /docs/oauth2-redirect and /redoc; a schema of every route and its shape
    # is exactly what an unauthenticated authority surface should not publish,
    # and the gate below would have to allowlist or refuse each. None exist.
    app = FastAPI(title="Nornyx Forge — Onboarding", version="0.1.0",
                  openapi_url=None, docs_url=None, redoc_url=None)
    # THE CONTROL-PLANE SESSION. Minted here, in the real composition root:
    # nine test modules and `attach_runtime_routes` compose or extend this app,
    # and the bearer must cover every one of them. Held only in memory
    # (app.state) and handed to the gate; never written to any default path,
    # never a cookie, never in a record, log, argv, env or prompt (A-027).
    session = ControlPlaneSession()
    app.state.session = session
    app.state.build = {"status": "never_run"}
    build_lock = threading.Lock()
    # ONE STORE, ONE WRITER AT A TIME. The capsule and the lifecycle are two
    # files in one git repository, and every save stages the whole tree, so
    # a capsule save that interleaved with a lifecycle save would sweep the
    # other's half-written file into its own commit (measured under review:
    # a concurrent proposal committed experience.json as "capsule: propose
    # P-3", and the lifecycle save then found nothing left to commit). Every
    # route that reads or writes the store does so under this lock, and so
    # does the build thread -- so a stale request is judged against the
    # CURRENT persisted state rather than the one its sender last saw, two
    # requests cannot each load the same state and both persist a
    # successor, and a reader never sees a file mid-write. The lock is held
    # around store access only, never around the build itself. A local
    # single-user surface needs no more.
    store_lock = threading.Lock()
    #: While a build runs: the authority Forge sealed when it began. Every
    #: read is answered from here and every write is refused, so nothing the
    #: provider writes to disk meanwhile can become trusted state. `None`
    #: when no build runs. Read and written under `store_lock` only.
    app.state.sealed = None

    #: ONE WITNESS PER APPLICATION INSTANCE, and that instance IS the bound.
    #: Every store
    #: handle below is constructed fresh per request and would remember
    #: nothing on its own; the witness is what makes "this instance last
    #: sealed" a fact rather than a request-scoped one. It is memory only,
    #: never written anywhere, and each `create_app` begins again from disk --
    #: a second one in the SAME operating-system process holds nothing, which
    #: is why the disclosure says instance and not process. See
    #: `ProcessWitness` for why that bound cannot be lifted locally.
    witness = ProcessWitness(at)

    def store() -> CapsuleStore:
        return CapsuleStore(root, seal_dir=seals, witness=witness)

    def restored(current: CapsuleStore, breach: CapsuleSealError, why: str) -> None:
        """The store no longer matches its seal: put the sealed authority back
        and record it on the trusted lifecycle when that lifecycle can still
        take a failure. Nothing from the untrusted disk state is read.

        `revision` is the revision the store is AT when this returns, not the
        one it was reset to. Recording the failure is itself a commit, so the
        two differ whenever a failure is recorded, and the reported value was
        measured naming a revision the store had already moved past.
        """
        revision, notes = current.restore(breach.snapshot)
        record = f"{why}: " + "; ".join(breach.problems + notes)
        sealed_lifecycle = breach.snapshot.files.get("experience.json")
        if sealed_lifecycle is not None:
            lifecycle = current.load_experience()
            if lifecycle["status"] == "active":
                failed = fail_lifecycle(lifecycle, SYSTEM_ACTOR, record[:500], at())
                revision = current.save_experience(failed, "authority restored from seal")
        app.state.last_restoration = {"revision": revision, "detail": record[:500]}

    def anchor() -> dict[str, Any]:
        """How the authority on disk is held: sealed by Forge, or never sealed.
        A protected store whose seal is missing never reaches here -- its load
        refused. The seal's currency is reported for what it is: Forge's last
        write, not independently anchored as the latest.

        `continuity` IS A SECOND FIELD AND NOT A BETTER VALUE OF THE FIRST.
        `currency` answers "is this seal anchored as the latest Forge ever
        wrote?" and the answer is still no, in the same word, because every
        local anchor was measured being rolled back with the set it anchored
        or undone by the same user.
        `continuity` answers a smaller question -- has the seal changed under
        THIS RUNNING APPLICATION INSTANCE? -- and `"process"` is the whole of
        its
        vocabulary, with `held_since` naming the interval it is true over.

        THE VALUE WORD IS WIDER THAN THE BOUND, and the bound is the claim.
        The `witness` closed over here belongs to one `create_app`: a second
        `create_app` in the same operating-system process holds nothing and
        answers over its own `held_since`, so `"process"` may not be read as a
        statement about the process. The shipped composition makes exactly one
        instance per process, so the two coincide on the shipped path. A fresh
        instance resets it -- on that path, a restart -- so it raises the cost
        of a silent rollback rather
        than closing it, and A-029 says so in those words.
        """
        current = store()
        sealed = current.sealed() is not None
        ident = current.seal_ident()
        return {
            "anchor": "sealed" if sealed else "unsealed",
            "currency": "not_independently_anchored" if sealed else None,
            "continuity": witness.continuity(ident) if sealed else None,
            "held_since": witness.held_since(ident) if sealed else None,
            "last_restoration": getattr(app.state, "last_restoration", None),
        }

    def provider_verdict(document: Mapping[str, Any]) -> GovernedEligibility | None:
        provider = document["authoritative"].get("provider")
        if provider is None:
            return None
        return eligibility(provider["name"], platform_word)

    def brd_state(document: Mapping[str, Any]) -> BrdState:
        """What BRD.md IS, measured against the capsule beside it.

        This used to be `(root.parent / "BRD.md").exists()`, and the
        journey reported that fact to the reader as "a derived BRD". The
        two are not the same claim, and the gap was reachable: a file
        overwritten by hand after the scope confirmation, and a legacy
        project whose BRD nobody derived, both passed as derived and both
        were handed to the build. `derived` is now an EQUALITY against the
        pure renderer over the confirmed region.

        THE DIGEST FOLLOWS THE FLOW PARSER'S CONVENTION rather than a
        second one. `parse_brd` reads with `read_text(encoding="utf-8")`
        -- which decodes and normalises line endings -- and hashes the
        decoded text; so does this, and the surface publishes the hex
        without the `sha256:` prefix `parse_brd` prepends. A later
        comparison between the two is therefore an equality, not a
        translation, and `test_f1_the_derived_brd_digest_is_the_flow_parsers_own_convention`
        holds it against the real parser.

        A file that exists and cannot be decoded is PRESENT AND NOT
        DERIVED, not absent: the honest reading of bytes that are there
        and are not the rendering.

        The measurement itself is `journey_receipt.measure_brd`, so this
        page and the journey receipt read `BRD.md` through one function and
        cannot come to disagree about it (A-058).
        """
        return measure_brd(root.parent / "BRD.md", document, render=brd_from_capsule)

    def project(current: CapsuleStore) -> dict[str, Any]:
        """The capsule, or the journey's refusal when no store exists at all.

        Only a MISSING store is translated; every other refusal the store
        raises -- unreadable, invalid, tampered, or a save it declined --
        passes through in the store's own words. A review measured the
        broader mapping reporting "no project exists" for a lifecycle that
        had in fact just been persisted. A running build seals the store:
        no write route reads it until the build ends.
        """
        if app.state.sealed is not None:
            raise JourneyRefusal(_SEALED)
        try:
            return current.load()
        except CapsuleStoreError:
            if not root.exists():
                raise JourneyRefusal(_NO_PROJECT) from None
            raise

    def recorded(current: CapsuleStore) -> dict[str, Any]:
        """The persisted lifecycle, or the journey's refusal when there is
        none. Corruption and tamper raise their own findings through.

        Only `ExperienceStateAbsent` is "none". It used to be every store
        refusal, so an unreadable lifecycle was reported as one never
        recorded (A-059)."""
        try:
            return current.load_experience()
        except ExperienceStateAbsent:
            raise JourneyRefusal(_NO_LIFECYCLE) from None

    @app.get("/", response_class=HTMLResponse)
    def page() -> str:
        return _PAGE

    @app.post(REDEEM_PATH)
    def redeem_session(payload: RedeemPayload):
        """Trade this run's outstanding bootstrap nonce for the bearer token.

        The launcher opened `/#<nonce>` and the page reads the fragment and
        posts it here; the fragment never reached the server, so this is the
        one place the nonce is seen. A valid, unexpired, unused nonce returns
        the token once; anything else is the fixed nonce-invalid refusal that
        echoes nothing. The gate allowlists this route and applies the
        browser-provenance checks; nothing here reads a bearer, because the
        caller does not have one yet.
        """
        token = session.redeem(payload.nonce)
        if token is None:
            return JSONResponse(status_code=404, content=dict(NONCE_INVALID))
        # The one response that carries the token is marked uncacheable: a
        # browser or an intermediary that stored it would hold the bearer
        # past the page's closure. `no-store` for HTTP/1.1 caches, `Pragma`
        # for the HTTP/1.0 ones a loopback proxy might still be.
        return JSONResponse(content={"token": token},
                            headers={"Cache-Control": "no-store", "Pragma": "no-cache"})

    @app.get("/api/state")
    def state():
        current = store()
        with store_lock:
            sealed = app.state.sealed
            if sealed is not None:
                # A build is running. The disk belongs to the provider until it
                # ends; the answer is the authority Forge sealed when it began.
                document = sealed["document"]
                lifecycle = sealed["lifecycle"]
                revision = sealed["snapshot"].revision
                # The same two witness fields as `anchor()`, from the same
                # witness: the build's own seal was recorded when it began, so
                # the interval a build runs inside is part of the one this
                # process holds and is not a separate claim.
                ident = current.seal_ident()
                held = {"anchor": "sealed", "build": "running",
                        "currency": "not_independently_anchored",
                        "continuity": witness.continuity(ident),
                        "held_since": witness.held_since(ident),
                        "last_restoration": getattr(app.state, "last_restoration", None)}
            else:
                try:
                    document = current.load()
                except CapsuleStoreError:
                    return {"initialized": False, "providers": list(PROVIDERS)}
                except CapsuleError as error:
                    return _refusal(error)
                try:
                    lifecycle = current.load_experience()
                    revision = current.revision()
                except ExperienceStateAbsent:
                    # Absence by TYPE. This matched "experience state" in the
                    # message, which the unreadable refusal also contains, and
                    # so reported a damaged lifecycle as never recorded (A-059).
                    lifecycle = None
                    revision = current.revision()
                except CapsuleError as error:
                    return _refusal(error)  # unreadable, invalid, tampered, or a store with no commit
                held = anchor()
        verdict = provider_verdict(document)
        brd = brd_state(document)
        return {
            "initialized": True,
            "project_id": document["project_id"],
            "authoritative": document["authoritative"],
            "proposals": document["proposed"],
            "digest_chain_length": len(document["digest_chain"]),
            "experience": lifecycle if lifecycle is not None else EXPERIENCE_ABSENT,
            "journey": journey_view(
                lifecycle, document, brd, build_lock.locked(),
                provider_blocker=None if verdict is None or verdict.eligible else verdict.reason,
            ),
            # Three fields for three facts. `brd_present` is kept because it
            # is what it always was -- whether the file is there -- and the
            # two beside it are the questions it was silently answering.
            "brd_present": brd.present,
            "brd_derived": brd.derived,
            "brd_digest": brd.digest,
            # Where the confirmed requirements came from (A-060): the same
            # report the BRD derivation's refusal and the receipt are built on.
            "source_provenance": provenance_report(document),
            "provider_eligibility": verdict.as_dict() if verdict is not None else None,
            "authority": held,
            "providers": list(PROVIDERS),
            "revision": revision,
        }

    @app.post("/api/project")
    def create_project(payload: ProjectPayload):
        """A project and its lifecycle, as one first revision.

        The capsule is created by a human (the capsule refuses otherwise)
        and the lifecycle is started at DISCOVER by the same human through
        the contract's own `start_experience`; the store commits both
        together, so there is no state in which the project exists and its
        lifecycle does not.
        """
        try:
            actor = payload.actor.to_actor()
            document = create_document(
                payload.project_id, payload.project_name, actor, at(),
            )
            lifecycle = start_tracking(actor, at())
            with store_lock:
                # A review measured a worker deleting the store mid-build and a
                # client re-creating it -- and the new store's seal overwriting
                # the old. Initializing is a store write like any other.
                if app.state.sealed is not None:
                    raise JourneyRefusal(_SEALED)
                revision = store().initialize(document, experience=lifecycle)
        except CapsuleError as error:
            return _refusal(error)
        return {
            "project_id": payload.project_id,
            "revision": revision,
            "lifecycle": {"stage": lifecycle["stage"], "status": lifecycle["status"]},
        }

    @app.post("/api/proposals")
    def create_proposal(payload: ProposalPayload):
        """Stores a proposal. An intent or a set of requirement rows that the
        BRD derivation or the capsule would refuse is refused HERE, before it
        is stored, with a plain-language explanation beside the technical
        reason (A-048); a value that passes is stored exactly as before."""
        current = store()
        with store_lock:
            try:
                document = project(current)
                # The capsule's own first refusal keeps its place: the actor.
                payload.actor.to_actor().validate()
                early = proposal_entry_refusal(payload.field, payload.value)
                if early is not None:
                    return JSONResponse(status_code=422, content=early.as_body())
                updated, proposal_id = propose(
                    document, payload.field, payload.value,
                    payload.actor.to_actor(), at(),
                )
                current.save(updated, f"capsule: propose {proposal_id}")
            except CapsuleError as error:
                return _refusal(error)
        return {"proposal_id": proposal_id, "status": "open"}

    @app.post("/api/proposals/{proposal_id}/confirm")
    def confirm_proposal(proposal_id: str, payload: ResolvePayload):
        """Confirms ONE proposal into the capsule's authority. This is not the
        lifecycle's CONFIRM: that is the separate scope confirmation below,
        and nothing here touches the lifecycle.

        An OPEN intent or requirements proposal that the BRD derivation would
        refuse -- one stored before A-048, or by a path other than the route
        above -- is refused here, before it reaches authority, in the same
        words the proposal route uses. The capsule's own refusals (a
        non-human actor, a missing or resolved proposal) keep their place
        ahead of it."""
        current = store()
        with store_lock:
            try:
                document = project(current)
                actor = payload.actor.to_actor()
                actor.validate()
                pending = next((row for row in document.get("proposed", [])
                                if row.get("proposal_id") == proposal_id), None)
                if actor.kind == "human" and pending is not None and pending.get("status") == "open":
                    early = proposal_entry_refusal(pending["field"], pending["value"])
                    if early is not None:
                        return JSONResponse(status_code=422, content=early.as_body())
                updated = confirm(document, proposal_id, actor, at())
                current.save(updated, f"capsule: confirm {proposal_id}")
            except CapsuleError as error:
                return _refusal(error)
        return {"proposal_id": proposal_id, "status": "confirmed"}

    @app.post("/api/proposals/{proposal_id}/reject")
    def reject_proposal(proposal_id: str, payload: ResolvePayload):
        current = store()
        with store_lock:
            try:
                document = project(current)
                updated = reject(document, proposal_id, payload.actor.to_actor(), at())
                current.save(updated, f"capsule: reject {proposal_id}")
            except CapsuleError as error:
                return _refusal(error)
        return {"proposal_id": proposal_id, "status": "rejected"}

    # -- the journey: semantic actions, each one canonical transition ------

    @app.post("/api/journey/start")
    def start_journey(payload: ResolvePayload):
        """Begin lifecycle tracking at DISCOVER for a project that has none.

        The bounded, human-controlled way in for a capsule that predates
        lifecycle orchestration. It starts where every lifecycle starts and
        infers nothing from the project's files; a project that already has
        a lifecycle is refused, because tracking begins once.
        """
        current = store()
        with store_lock:
            try:
                project(current)
                try:
                    existing = current.load_experience()
                except ExperienceStateAbsent:
                    # Only a lifecycle never recorded may be started. Any other
                    # refusal propagates: a damaged lifecycle replaced by a
                    # fresh DISCOVER would be history overwritten (A-059).
                    existing = None
                if existing is not None:
                    return _refused(
                        f"a lifecycle is already recorded at {existing['stage']}; "
                        "tracking starts once"
                    )
                started = start_tracking(payload.actor.to_actor(), at())
                current.save_experience(started, "started at DISCOVER")
            except CapsuleError as error:
                return _refusal(error)
        return {"stage": started["stage"], "status": started["status"]}

    @app.post("/api/journey/confirm-scope")
    def confirm_project_scope(payload: ResolvePayload):
        """The human scope confirmation: lifecycle CONFIRM.

        Loads the persisted lifecycle and the authoritative capsule, lets
        the journey mapping name what is still missing, and otherwise asks
        the contract to advance into CONFIRM under the requesting actor --
        which the contract grants to a human and to nobody else.
        """
        current = store()
        with store_lock:
            try:
                document = project(current)
                lifecycle = recorded(current)
                updated = confirm_scope(
                    lifecycle, document, brd_state(document),
                    payload.actor.to_actor(), at(),
                )
                current.save_experience(updated, "reached CONFIRM")
            except CapsuleError as error:
                return _refusal(error)
        return {"stage": updated["stage"], "status": updated["status"]}

    @app.post("/api/journey/retry")
    def retry_journey(payload: ResolvePayload):
        """Re-enter a failed stage. The contract's own retry; no second
        state machine, and nothing about the failure is forgotten."""
        actor = _human_act(payload, "retrying")
        if isinstance(actor, JSONResponse):
            return actor
        current = store()
        with store_lock:
            try:
                project(current)
                lifecycle = recorded(current)
                updated = retry_after_failure(lifecycle, actor, at())
                current.save_experience(updated, f"retried at {updated['stage']}")
            except CapsuleError as error:
                return _refusal(error)
        return {"stage": updated["stage"], "status": updated["status"]}

    @app.post("/api/journey/ready")
    def mark_project_ready(payload: ResolvePayload):
        """The human completion claim: lifecycle READY.

        Presents to the contract exactly the gate-results and
        governance-validation references GOVERN recorded, read back from
        the persisted lifecycle. A build that recorded no governance
        validation is refused by the contract, in its words; nothing here
        supplies what the build did not produce.

        AND THE CLAIM HAS TO BE ABOUT WHAT WAS BUILT. The capsule and the
        BRD are read again here and compared with what the BUILD transition
        recorded: content that moved after the build, and a build that
        recorded no binding at all, are both refused by name.
        """
        current = store()
        with store_lock:
            try:
                document = project(current)
                lifecycle = recorded(current)
                updated = mark_ready(lifecycle, document, brd_state(document),
                                     payload.actor.to_actor(), at())
                current.save_experience(updated, "reached READY")
            except CapsuleError as error:
                return _refusal(error)
        return {"stage": updated["stage"], "status": updated["status"]}

    @app.post("/api/journey/restore")
    def restore_authority(payload: ResolvePayload):
        """Put the sealed authority back after the store stopped matching it.

        A human act, offered only while the store fails its seal. Nothing on
        the untrusted disk is read: the store is reset to what Forge last
        wrote, the lifecycle -- if it was active -- records the restoration
        as a failure that names what moved, and the store is sealed again.

        WHAT THE RECORD MAY SAY. It used to say the store "was modified
        outside Forge", and that sentence goes into PERMANENT lifecycle
        history. It is not measured: `save` commits and then seals, so a Forge
        process that dies between the two produces this exact finding with no
        external actor anywhere in it -- and the history then blamed one.
        What the record names now is what was measured (the revision and byte
        differences) and the identity SUPPLIED with the request that asked for
        the restoration. Supplied, not established: `actor.ident` is taken
        verbatim from the request body and validated only for shape, on a
        surface whose trust boundary above says in as many words that it does
        not authenticate humans. Round 2 caught this paragraph claiming
        otherwise -- a slice that removed two unmeasured actor claims had put
        a third in their place. The record therefore says who ASKED, as the
        request stated it, and nothing about who moved the store: that is not
        known here, and git metadata could not tell us either, because a
        writer inside the store commits with the store's own identity.
        """
        actor = _human_act(payload, "restoring the authority store")
        if isinstance(actor, JSONResponse):
            return actor
        current = store()
        with store_lock:
            if app.state.sealed is not None:
                return _refused(_SEALED)
            try:
                snapshot = current.sealed()
                if snapshot is None:
                    # A protected store with no seal is the missing-anchor
                    # finding, not "nothing to restore"; a legacy store is.
                    # The witness is deliberately not consulted here: a seal
                    # that is GONE is E9's unrestorable finding, and making it
                    # restorable from memory is a separate decision (A-029).
                    current.assert_sealed()
                    return _refused("this store has no seal to restore from")
                # THE WITNESS IS ASKED FIRST, and that ordering is the opposite
                # of `assert_sealed`'s on purpose. There the question is which
                # finding to report, and the seal's own is the one with a
                # measured store-versus-seal difference in it. Here the question
                # is what to put BACK, and the snapshot this process wrote is
                # better provenance than a seal that arrived on disk from
                # somewhere else -- including when the store fails that seal
                # too, which is the case the load path hands to the disk seal.
                expected = witness.expected(current.seal_ident())
                if expected is not None and snapshot != expected:
                    # The interval ends here even when no load reached the
                    # finding first, so `continuity` never spans a replacement
                    # this route restored: `assert_sealed` marks it on the read
                    # path, and a person may reach this route without one.
                    witness.interrupted(current.seal_ident())
                    restored(current, CapsuleSealReplaced.between(snapshot, expected),
                             "the authority store and its seal were replaced while "
                             f"Forge was running; restored by {actor.ident}")
                else:
                    problems = current.seal_problems(snapshot)
                    if not problems:
                        return _refused(
                            "the store matches its seal; there is nothing to restore")
                    restored(current, CapsuleSealError(problems, snapshot),
                             f"the authority store no longer matched Forge's seal; "
                             f"restored by {actor.ident}")
                lifecycle = current.load_experience()
            except CapsuleError as error:
                return _refusal(error)
        return {"stage": lifecycle["stage"], "status": lifecycle["status"],
                "restoration": app.state.last_restoration}

    @app.post("/api/build")
    def trigger_build(payload: ResolvePayload):
        """Run the governed build for this project, from confirmed state only.

        The no-terminal path to `nornyx-forge build`: the flow runs over the
        PROJECT directory with the capsule's CONFIRMED provider, in
        greenfield mode (a fresh user project is not a certified
        foundation, and saying so is what the mode vocabulary is for). The
        prerequisites are refused by name -- no derived BRD, no confirmed
        provider, a build already running -- and triggering is a human act
        on this surface, judged by the same KIND rule as every confirmation.

        The lifecycle enters BUILD through the contract before the flow
        starts, under the person who started it. When the flow completes,
        the thread records what the translated result licenses -- TEST,
        then GOVERN -- as the system actor, and a flow that raised, returned
        nothing usable, or was not accepted is recorded as a failure of the
        stage the workflow is at. The flow's own result is recorded
        verbatim, gates and worker endings included; this route improves no
        news, and no field a worker wrote is read as lifecycle evidence.
        """
        actor = _human_act(payload, "starting a build")
        if isinstance(actor, JSONResponse):
            return actor
        current = store()
        project_dir = root.parent
        held = False
        # ONE ACQUISITION FROM THE DOCUMENT READ TO `begin_build`.
        #
        # This used to read the document under the lock, RELEASE it, measure
        # `BRD.md` and re-take the lock to position the lifecycle over the pair
        # it had read before. A confirmation landing in that window won 7 of 8
        # unforced attempts under review, and the build then ran over a capsule
        # its binding did not name. Nothing was laundered -- the BUILD row
        # records the stale pair and READY refuses it afterwards -- but the
        # lifecycle was left at a dead end by a plain concurrent request rather
        # than by anything its owner did, which is not an outcome a race gets
        # to choose. Every read the decision rests on, and the decision itself,
        # now happen under one hold: a confirmation either lands before the
        # document read or waits until the store is sealed and is refused.
        #
        # `build_lock` IS TAKEN INSIDE `store_lock` AND NEVER WAITS. The build
        # thread takes them the other way round (build_lock for its whole
        # life, store_lock for each write), so a BLOCKING acquire here would
        # be a lock-order inversion; `blocking=False` cannot wait and so
        # cannot deadlock, and the refusal it returns is the one the route
        # already gave.
        #
        # The window this closes is the build's SETUP. The unbounded stretch
        # while the lifecycle sits at TEST or GOVERN is not a window a lock can
        # close, and A-032 names it.
        try:
            with store_lock:
                if app.state.sealed is not None:
                    return _refused("a build is already running for this project")
                document = project(current)
                provider = document["authoritative"].get("provider")
                if provider is None:
                    return _refused("no confirmed provider; confirm one before building")
                # DECLARED IS NOT ELIGIBLE. Decided here, before the lifecycle
                # moves and before any flow exists: an ineligible provider is
                # refused in the contract's words, nothing is tried in its
                # place, and the lifecycle stays exactly where it was.
                verdict = eligibility(provider["name"], platform_word)
                if not verdict.eligible:
                    return JSONResponse(status_code=409, content={
                        "refused": verdict.reason, "eligibility": verdict.as_dict(),
                        "explanation": eligibility_summary(verdict.as_dict()),
                    })
                # THE BRD THE BUILD WILL READ, measured before anything moves.
                # The flow parses `BRD.md` from disk at run time, so "a derived
                # BRD" has to mean the bytes that are there and not a file that
                # once was. The sentence comes from the journey so the route and
                # the page cannot drift apart on what the prerequisite is called.
                brd = brd_state(document)
                refusal = build_brd_refusal(brd)
                if refusal is not None:
                    return _refused(refusal)
                if not build_lock.acquire(blocking=False):
                    return _refused("a build is already running for this project")
                held = True
                lifecycle = recorded(current)
                positioned, advanced = begin_build(lifecycle, document, brd, actor, at())
                if advanced:
                    current.save_experience(positioned, "reached BUILD")
                # A store from before sealing existed is protected by Forge's
                # own commit before the seal is taken, so that Forge's own
                # build never reads as a breach of its own seal.
                current.protect()
                # SEAL. From here until the thread ends, this is the only
                # authority the surface answers from, and the store on disk
                # is the provider's to scribble on -- it will be checked
                # against this seal before anything it holds is believed.
                snapshot = current.seal()
                if snapshot is None:  # pragma: no cover - the app always seals
                    raise CapsuleStoreError("the store has no seal directory")
                app.state.sealed = {
                    "document": document, "lifecycle": positioned, "snapshot": snapshot,
                }
        except CapsuleError as error:
            if held:
                build_lock.release()
            return _refusal(error)
        except BaseException:
            # Anything else -- an absent git, an interrupted request -- must
            # not leave the build lock held for the rest of the session.
            with store_lock:
                app.state.sealed = None
            if held:
                build_lock.release()
            raise
        app.state.build = {"status": "running", "provider": provider["name"]}

        def run() -> None:
            outcome: dict[str, Any]
            result: Any = _NOT_RETURNED
            try:
                flow = flow_factory(
                    project_dir,
                    worker_mode="claude-code",
                    repo_mode="greenfield",
                    provider=provider["name"],
                )
                result = flow.run()
                outcome = {
                    "status": "finished",
                    "provider": provider["name"],
                    "accepted": isinstance(result, Mapping) and bool(result.get("accepted")),
                    "result": result,
                }
            except Exception as error:  # noqa: BLE001 - recorded, not judged
                outcome = {"status": "failed", "error": str(error)}
            try:
                with store_lock:
                    sealed_snapshot: AuthoritySnapshot = app.state.sealed["snapshot"]
                    problems = current.seal_problems(sealed_snapshot)
                    if problems:
                        # THE PROVIDER MOVED THE AUTHORITY. Nothing it left on
                        # disk is read, and its result is not translated: the
                        # sealed state is put back and the run is recorded as
                        # a failure that names what moved.
                        breach = CapsuleSealError(problems, sealed_snapshot)
                        restored(current, breach,
                                 "the provider modified the project's authority store "
                                 "during the build; its result is not translated")
                        lifecycle = current.load_experience()
                        outcome["lifecycle"] = {
                            "recorded": True,
                            "stage": lifecycle["stage"],
                            "status": lifecycle["status"],
                            "authority": "restored from seal",
                        }
                    else:
                        lifecycle = current.load_experience()
                        if result is _NOT_RETURNED:
                            steps = [(build_error(lifecycle, outcome["error"], at()),
                                      "build did not complete")]
                        else:
                            steps = list(build_outcome(lifecycle, result, at))
                        # THE PRODUCED-APPLICATION MANIFEST (A-051), for an
                        # accepted build the contract licenses to GOVERN, and
                        # only here: under the store lock, after the store has
                        # just matched the seal taken at BUILD, rendered from
                        # Forge's own records and saved IN THE SAME COMMIT as
                        # the GOVERN transition. A build it is not issued for
                        # is recorded exactly as before; READY is unchanged.
                        final = steps[-1][0] if steps else None
                        issued = None
                        if (outcome.get("accepted") is True and final is not None
                                and final["stage"] == "GOVERN" and final["status"] == "active"):
                            # NEVER THE REASON A BUILD GOES UNRECORDED: an
                            # issuance that raises issues nothing, says why, and
                            # the transition is saved exactly as it was before.
                            try:
                                issued = issue_manifest(
                                    project_root=project_dir, store_root=root, result=result,
                                    document=app.state.sealed["document"], lifecycle=lifecycle,
                                    sealed_revision=sealed_snapshot.revision,
                                    platform=platform_word,
                                )
                            except Exception as error:  # noqa: BLE001 - recorded, not raised
                                issued = ManifestIssue(None, (
                                    "Forge could not issue the manifest: "
                                    f"{type(error).__name__}: {str(error)[:300]}",))
                            outcome["produced_application"] = issued.as_dict()
                        try:
                            for step, message in steps:
                                if issued is not None and issued.text is not None and step is final:
                                    current.save_produced_application(step, issued.text, message)
                                else:
                                    current.save_experience(step, message)
                                lifecycle = step
                        except CapsuleSealError as breach:
                            # WHAT WAS SEALED IS NOT WHAT FORGE RENDERED: the
                            # commit is removed with the seal it followed, and
                            # the run is a failure that says so.
                            restored(current, breach,
                                     "the authority Forge sealed for the accepted build is "
                                     "not what it rendered; the build is not recorded")
                            lifecycle = current.load_experience()
                            outcome["produced_application"] = {
                                "manifest": None, "findings": list(breach.problems)}
                            outcome["lifecycle"] = {
                                "recorded": True,
                                "stage": lifecycle["stage"],
                                "status": lifecycle["status"],
                                "authority": "restored from seal",
                            }
                        else:
                            outcome["lifecycle"] = {
                                "recorded": True,
                                "stage": lifecycle["stage"],
                                "status": lifecycle["status"],
                            }
            except Exception as error:  # noqa: BLE001 - the record, not the run
                outcome["lifecycle"] = {"recorded": False, "error": str(error)}
            finally:
                # Published last, so a poller that sees a terminal build
                # status also sees the lifecycle that status produced; the
                # seal is lifted only once the store is Forge's again.
                with store_lock:
                    app.state.sealed = None
                app.state.build = outcome
                build_lock.release()

        try:
            threading.Thread(target=run, name="forge-build", daemon=True).start()
        except BaseException:
            # A thread that never started cannot release anything itself.
            with store_lock:
                app.state.sealed = None
            app.state.build = {"status": "never_run"}
            build_lock.release()
            raise
        return {"status": "running", "provider": provider["name"]}

    @app.get("/api/build")
    def build_status():
        """The build's state as last recorded IN THIS SERVER SESSION. Never
        improved, never guessed; the lifecycle's persisted position is the
        record that survives a restart, and /api/state carries it."""
        return app.state.build

    @app.post("/api/brd")
    def derive_brd():
        """Derive the project's BRD from the CONFIRMED capsule region.

        The bridge from plain language to the build flow, with the
        authority line intact: only confirmed intent and requirements reach
        the document, the derivation refuses a proposal-only capsule with
        its own reason, and the file lands in the project directory beside
        the capsule -- where the build reads it.
        """
        current = store()
        with store_lock:
            try:
                document = project(current)
                rendered = brd_from_capsule(document)
            except BrdAuthoringError as error:
                return JSONResponse(status_code=409, content={"refused": str(error)})
            except CapsuleStoreError:
                return _refused(_NO_PROJECT)
            except CapsuleError as error:
                return _refusal(error)
        target = root.parent / "BRD.md"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(rendered, encoding="utf-8", newline="")
        return {"written": str(target), "bytes": len(rendered.encode("utf-8"))}

    @app.get("/api/sharing-preview")
    def sharing():
        """What sharing WOULD contain, for the user's review. Never sent.

        Serves the minimized payload derived by the sharing module — counts,
        closed-vocabulary names, one fingerprint, and the transmission state
        as data. The module has no network path, and neither does this
        route: display is the whole feature until a founder decision
        authorizes a receiving backend.
        """
        current = store()
        with store_lock:
            if app.state.sealed is not None:
                return sharing_preview(app.state.sealed["document"], app.state.sealed["lifecycle"])
            try:
                document = current.load()
            except CapsuleStoreError:
                return JSONResponse(
                    status_code=409,
                    content={"refused": "no project exists to preview sharing for"},
                )
            except CapsuleError as error:
                return _refusal(error)
            try:
                experience: Mapping[str, Any] | None = current.load_experience()
            except ExperienceStateAbsent:
                experience = None
            except CapsuleError as error:
                return _refusal(error)
        return sharing_preview(document, experience)

    @app.get("/api/governance")
    def governance():
        """Two kinds of contract, never blurred into one list.

        `contracts` is Forge's own governance: every contract packaged with
        Forge, the same for every project. `project` is this project's: the
        contract its CONFIRMED region generates, from the store's verified
        authority -- the sealed authority while a build runs -- and never from
        `BRD.md`, a derived file anyone can edit (A-059). This used to serve
        the packaged contracts alone under the page's claim that they were
        "the contracts that actually govern this project".

        `verify_round_trip` is the only producer used here: if a contract
        cannot be rendered AND parsed back to the same facts, this route
        reports the failure instead of serving an unguarded view. A store
        whose authority cannot be trusted -- unreadable, invalid or tampered
        -- refuses the whole route in its own words. That is stricter than
        `/api/state`, which still reports an unreadable capsule as an
        uninitialized project; the two agree on invalid and tampered.
        """
        views = []
        for path in sorted(contracts.glob("*.nyx")):
            try:
                rendered = verify_round_trip(
                    yaml.safe_load(path.read_text(encoding="utf-8"))
                )
            except (RenderingError, yaml.YAMLError, OSError) as error:
                return JSONResponse(
                    status_code=502,
                    content={"refused": f"{path.name}: {error}"},
                )
            views.append({"file": path.name, "view": rendered})
        current = store()
        with store_lock:
            sealed = app.state.sealed
            if sealed is not None:
                document: Mapping[str, Any] | None = sealed["document"]
            else:
                # The seal check runs FIRST, and a sealed store's capsule is
                # parsed from the one snapshot that check validated, as the
                # journey receipt reads it (A-058). Only a store refusal over a
                # project directory that is not there at all is "no project":
                # a sealed store whose directory was removed is the seal's
                # finding, refused, never reported absent.
                try:
                    held = current.load_sealed()
                    document = held[0] if held is not None else current.load()
                except CapsuleStoreError as error:
                    if root.exists():
                        return _refusal(error)
                    document = None
                except CapsuleError as error:
                    return _refusal(error)
        return {"contracts": views, "project": _project_contract(document)}

    @app.exception_handler(RequestValidationError)
    async def _malformed_request(_request: Request, _exc: RequestValidationError):
        """A body the route's model could not accept, refused without echoing
        it. FastAPI's default handler returns the submitted `input` and pydantic
        `ctx`; on an unauthenticated authority surface that is a reflection
        channel, so the handler is overridden to a fixed shape."""
        return JSONResponse(status_code=422, content=dict(BAD_SHAPE))

    # THE GATE, OUTERMOST. Installed last as a user middleware so it wraps the
    # whole app -- every route above and every route `attach_runtime_routes`
    # adds afterwards. `onboarding_serve.assemble` adds the Host rule after
    # this returns, which then sits outside the gate; both run before serving.
    app.add_middleware(SessionGate, session=session)
    return app


_PAGE = """<!doctype html>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'">
<title>Nornyx Forge — Onboarding</title>
<style>
 body{font-family:system-ui,sans-serif;max-width:44rem;margin:2rem auto;padding:0 1rem;line-height:1.5}
 fieldset{margin:1rem 0;border:1px solid #999;border-radius:4px}
 pre{white-space:pre-wrap;background:#f4f4f4;padding:0.75rem;overflow-x:auto}
 button{margin:0.25rem 0}
 #notice{color:#a00;min-height:1.5em}
 #stage{font-weight:bold}
 .failed{color:#a00}
 ul{margin:0.25rem 0}
 [hidden]{display:none}
 .prop{margin:0.25rem 0}
</style>
<h1>Nornyx Forge</h1>
<p>Describe what you need. It becomes a <em>proposal</em>; nothing is
authoritative until you confirm it. The governance shown below is rendered
from contracts: your project's own, generated from what you confirmed, and
Forge's own, packaged with it — the contracts, not
this page, are the authority for what they say. A contract generated for your
project is not an approval of it.</p>
<div id="nosession" hidden>
 <fieldset><legend>This page has no Forge session</legend>
  <p>Start Forge from its launcher, or press Reconnect. Reloading this page
  loses the session by design — the token is never stored, so a fresh page
  must be opened from Forge itself.</p>
  <div id="session_msg"></div>
  <button id="b_reconnect" onclick="reconnect()">Reconnect</button></fieldset>
</div>
<div id="app" hidden>
<fieldset><legend>Your name</legend>
 <input id="who" placeholder="your name"></fieldset>
<fieldset><legend>1 · Create the project</legend>
 <input id="pid" placeholder="project-id"> <input id="pname" placeholder="Project name">
 <button onclick="createProject()">Create</button></fieldset>
<fieldset><legend>2 · Describe what you need</legend>
 <p id="need_hint">One line. List the separate things the application must do as requirements below.</p>
 <textarea id="need" rows="3" cols="50" placeholder="I need an application that..." aria-describedby="need_hint"></textarea>
 <button onclick="proposeNeed()">Propose</button></fieldset>
<fieldset><legend>List what the application must do (optional)</legend>
 <p id="rq_hint">One requirement per row, each on one line. The rows are proposed together, and nothing is authoritative until you confirm the proposal.</p>
 <ol id="rq_rows" aria-describedby="rq_hint"></ol>
 <button type="button" id="b_rq_add" onclick="addRequirementFromButton()">Add a requirement</button>
 <button type="button" id="b_rq_propose" onclick="proposeRequirements()" disabled>Propose requirements</button></fieldset>
<fieldset><legend>Your original specification</legend>
 <p id="src_hint">Paste the text your need and requirements come from, exactly as you wrote it. Forge records its fingerprint (SHA-256) and lists its unmapped source text: each heading, list item, paragraph or fenced block, or part of one, that no requirement record maps. If you wrote your need only here, use what you typed above. No BRD or contract is made until it is confirmed.</p>
 <textarea id="source_spec" rows="6" cols="50" aria-describedby="src_hint"></textarea>
 <button type="button" onclick="useTypedAsSource()">Use what I typed above</button>
 <button type="button" onclick="proposeSource()">Propose as the original specification</button>
 <p id="src_rows_hint">For each confirmed requirement: the part of the specification it came from, and, if it is not word for word, what changed and what was left out. Leave the part empty for a requirement that is not in the specification at all.</p>
 <ol id="src_rows" aria-describedby="src_rows_hint"></ol>
 <button type="button" id="b_src_propose" onclick="proposeRequirementSources()" disabled>Propose where the requirements came from</button>
 <div id="provenance"></div></fieldset>
<fieldset><legend>3 · Choose your engineering agent</legend>
 <select id="provider"></select>
 <button onclick="proposeProvider()">Propose</button></fieldset>
<fieldset><legend>Open proposals — confirming is your act, not the model's</legend>
 <div id="proposals"></div></fieldset>
<fieldset><legend>4 · Your project's lifecycle</legend>
 <div>Stage: <span id="stage">—</span> <span id="status"></span></div>
 <div id="next"></div>
 <div id="scope"></div>
 <div id="failure" class="failed"></div>
 <div id="blockers"></div>
 <div>
  <button id="b_start" onclick="act('/api/journey/start')">Start lifecycle tracking</button>
  <button id="b_brd" onclick="deriveBrd()">Derive BRD</button>
  <button id="b_confirm" onclick="act('/api/journey/confirm-scope')">Confirm scope</button>
  <button id="b_build" onclick="act('/api/build')">Start build</button>
  <button id="b_retry" onclick="act('/api/journey/retry')">Retry</button>
  <button id="b_ready" onclick="act('/api/journey/ready')">Mark ready</button>
  <button id="b_restore" onclick="act('/api/journey/restore')">Restore sealed authority</button>
 </div>
 <div id="notice" role="alert"></div>
 <div>Build (this server session): <span id="build">—</span></div>
 <div>Authority: <span id="authority">—</span></div></fieldset>
<fieldset><legend>Project state</legend><pre id="state">loading…</pre></fieldset>
<fieldset><legend>Sharing preview — reviewed here, never sent</legend>
 <button onclick="sharingPreview()">Show sharing preview</button><pre id="share"></pre></fieldset>
<fieldset><legend>This project's contract</legend>
 <p id="gov_project_standing"></p>
 <pre id="gov_project">loading…</pre></fieldset>
<fieldset><legend>Forge's own governance</legend>
 <p>The contracts packaged with Forge. They are the same for every project
 and are not generated from your requirements.</p>
 <pre id="gov_forge">loading…</pre></fieldset>
<fieldset><legend>Forge on this computer</legend>
 <div id="runtime">runtime: —</div>
 <button id="b_stop" onclick="stopForge()" disabled>Stop Forge</button></fieldset>
</div>
<script>
// The bearer for this run. Kept in this closure ONLY: never a cookie, never
// web storage, never the URL. A reload loses it by design, which is why the
// no-session state offers Reconnect and beforeunload warns while it is held.
let token = null;
const actor = () => ({kind: "human", ident: document.getElementById("who").value || "user"});
const json = (r) => r.json();
const text = (id, value) => { document.getElementById(id).textContent = value; };
// Every call carries the bearer and no ambient credential. Allowlisted reads
// (/, /api/runtime) tolerate its absence; everything else needs it.
function authFetch(url, opts){
  opts = opts || {};
  const headers = Object.assign({}, opts.headers || {});
  if(token){ headers["Authorization"] = "Bearer " + token; }
  return fetch(url, Object.assign({}, opts, {headers: headers, credentials: "omit"}));
}
async function call(url, body, fromEditor){
  const r = await authFetch(url, {method: "POST", headers: {"content-type": "application/json"},
                                  body: JSON.stringify(body)});
  const data = await r.json().catch(() => ({}));
  clearRowErrors();
  if(r.ok){ text("notice", ""); } else { showRefusal(data, fromEditor === true); }
  await refresh();
}
// A refusal that explains itself (A-048) is shown in plain words first and the
// technical reason beneath, and the row it names is marked and focused; any
// other refusal is shown as before. The notice is a live region (role=alert),
// so either is announced. The server decides both sentences; the page renders.
function showNotice(message){
  clearRowErrors();
  document.getElementById("notice").textContent = message;
}
function showRefusal(data, fromEditor){
  const notice = document.getElementById("notice");
  notice.replaceChildren();
  if(!data.explanation){ notice.textContent = "Refused: " + (data.refused || JSON.stringify(data)); return; }
  const plain = document.createElement("p");
  plain.textContent = data.explanation;
  const technical = document.createElement("p");
  technical.textContent = "Technical reason: " + (data.refused || "");
  notice.append(plain, technical);
  // Only a refusal of the editor's own proposal is about the rows in it; a
  // refusal of another call (confirming an open proposal) may name an RQ
  // number the editor holds with other text (Codex P2 4350877316's audit).
  if(!fromEditor){ return; }
  for(const item of rowItems()){
    if(item.dataset.rqid !== data.row){ continue; }
    const input = item.querySelector("input"), error = item.querySelector(".rq_error");
    error.textContent = data.explanation;
    input.setAttribute("aria-invalid", "true");
    input.focus();
  }
}
// The requirement rows (A-048). A draft on this page only: what the capsule
// holds changes by a proposal and its confirmation, never by editing a row.
// Each row keeps its id while it is edited or its neighbours are removed, and
// a new row takes the next unused number, so RQ-3 stays RQ-3. Built with DOM
// APIs and textContent, like the proposal rows below (F15).
let rowsEdited = false;
const rowItems = () => Array.from(document.getElementById("rq_rows").children);
// A new row's number: the smallest from 1 to the capsule schema's bound that no
// row holds, compared by number -- the rule the server states as
// brd_authoring.smallest_unused_requirement_id. The bound is the capsule's own
// constant, written into this page when it is served, so the page never
// generates an id the schema refuses (Codex P2 4336275226).
const REQUIREMENT_NUMBER_LIMIT = __REQUIREMENT_NUMBER_LIMIT__;
function smallestUnusedRequirementNumber(){
  // Only one to six ASCII digits hold a number, as in the domain rule; any
  // other suffix holds none on either side (Codex P2 4337040952).
  const used = new Set();
  for(const item of rowItems()){
    const held = item.dataset.rqid.match(/^RQ-([0-9]{1,6})$/);
    if(held){ used.add(Number(held[1])); }
  }
  for(let n = 1; n <= REQUIREMENT_NUMBER_LIMIT; n++){ if(!used.has(n)){ return n; } }
  return null;
}
function addRequirementFromButton(){
  const number = smallestUnusedRequirementNumber();
  if(number === null){
    showNotice("Every requirement number from RQ-1 to RQ-" + REQUIREMENT_NUMBER_LIMIT
               + " is in use, so no row was added. Remove a requirement first.");
    return;
  }
  rowsEdited = true;
  addRequirementRow("RQ-" + number, "").focus();
}
function addRequirementRow(id, value){
  const item = document.createElement("li");
  item.dataset.rqid = id;
  const label = document.createElement("label");
  const input = document.createElement("input");
  input.type = "text";
  input.size = 60;
  input.value = value;
  input.id = "rq_text_" + item.dataset.rqid;
  label.htmlFor = input.id;
  label.textContent = "Requirement " + item.dataset.rqid + " ";
  input.addEventListener("input", () => { rowsEdited = true; });
  const remove = document.createElement("button");
  remove.type = "button";
  remove.textContent = "Remove";
  remove.setAttribute("aria-label", "Remove requirement " + item.dataset.rqid);
  remove.addEventListener("click", () => { item.remove(); rowsEdited = true; rowsChanged(); });
  const error = document.createElement("div");
  error.className = "rq_error failed";
  error.id = "rq_error_" + item.dataset.rqid;
  input.setAttribute("aria-describedby", error.id);
  item.append(label, input, document.createTextNode(" "), remove, error);
  document.getElementById("rq_rows").append(item);
  rowsChanged();
  return input;
}
// Disabled only when there is nothing to propose: no row, and nothing
// confirmed to clear. With no row left over a confirmed set, the button
// proposes the empty set, and says so (Codex P2 4335007103).
let confirmedRequirementCount = 0;
function rowsChanged(){
  const button = document.getElementById("b_rq_propose");
  const empty = rowItems().length === 0;
  button.disabled = empty && confirmedRequirementCount === 0;
  button.textContent = empty ? "Propose removing all requirements" : "Propose requirements";
}
function clearRowErrors(){
  for(const item of rowItems()){
    item.querySelector(".rq_error").textContent = "";
    item.querySelector("input").removeAttribute("aria-invalid");
  }
}
function requirementRows(){
  return rowItems().map(item => ({id: item.dataset.rqid, text: item.querySelector("input").value}));
}
// Until the person edits a row, the editor shows what the capsule holds, so a
// confirmed set can be edited and proposed again; after an edit it is theirs.
function renderRequirementRows(confirmed){
  confirmedRequirementCount = (confirmed || []).length;
  if(!rowsEdited){
    document.getElementById("rq_rows").replaceChildren();
    for(const row of (confirmed || [])){ addRequirementRow(row.id, row.text); }
    rowsEdited = false;
  }
  rowsChanged();
}
function proposeRequirements(){
  // From here the rows are the person's draft, and no refresh replaces them:
  // after a refusal, rebuilding them from the capsule discarded the row the
  // refusal marked, its message, aria-invalid, the focus, and the refused
  // text itself (Codex P2 4350877316). A row is edited and proposed again.
  rowsEdited = true;
  call("/api/proposals", {field: "requirements", value: requirementRows(), actor: actor()}, true);
}
// The original specification and where each requirement came from (A-060).
// The page proposes; the server judges every record, and nothing here decides
// whether a part occurs in the specification except to fill a suggestion.
function useTypedAsSource(){
  const lines = [need.value, ...requirementRows().map(row => row.text)].filter(line => line.trim());
  document.getElementById("source_spec").value = lines.join("\\n");
}
function proposeSource(){
  call("/api/proposals", {field: "source_specification",
                          value: {text: document.getElementById("source_spec").value}, actor: actor()});
}
let sourcesEdited = false;
// The confirmed requirements the rows were last built for. A draft survives a
// refresh only while that set is unchanged: when a requirement is added,
// removed or rewritten the rows are rebuilt, keeping the person's draft for
// each requirement whose id and text are the same (Codex P2 4489372674).
let sourceRowsFor = null;
function sourceItems(){ return Array.from(document.getElementById("src_rows").children); }
function sourceRecord(item){
  const excerpt = item.querySelector("textarea").value;
  const change = item.querySelector("input").value;
  const kind = excerpt === "" ? "added" : (excerpt === item.dataset.text ? "verbatim" : "changed");
  return {requirement: item.dataset.rqid, kind: kind, excerpt: excerpt,
          change: kind === "verbatim" ? "" : change};
}
function renderSourceRows(authoritative){
  const rows = authoritative.requirements || [];
  const source = (authoritative.source_specification || {}).text;
  const recorded = new Map((authoritative.requirement_sources || []).map(r => [r.requirement, r]));
  // With no requirements left, an empty proposal is what clears records that
  // name the removed ones, so it is offered whenever any are held
  // (Codex P2 4489372678).
  document.getElementById("b_src_propose").disabled =
    !(source !== undefined && (rows.length || recorded.size));
  const rowsFor = JSON.stringify(rows.map(row => [row.id, row.text]));
  if(sourcesEdited && rowsFor === sourceRowsFor){ return; }
  const drafts = new Map();
  if(sourcesEdited){
    for(const item of sourceItems()){
      drafts.set(JSON.stringify([item.dataset.rqid, item.dataset.text]),
                 {excerpt: item.querySelector("textarea").value, change: item.querySelector("input").value});
    }
  }
  sourceRowsFor = rowsFor;
  const host = document.getElementById("src_rows");
  host.replaceChildren();
  for(const row of rows){
    const item = document.createElement("li");
    item.dataset.rqid = row.id;
    item.dataset.text = row.text;
    const held = drafts.get(JSON.stringify([row.id, row.text])) || recorded.get(row.id);
    const heading = document.createElement("div");
    heading.textContent = row.id + ": " + row.text;
    const excerpt = document.createElement("textarea");
    excerpt.rows = 2;
    excerpt.cols = 50;
    excerpt.id = "src_part_" + row.id;
    excerpt.value = held ? held.excerpt : (source !== undefined && source.includes(row.text) ? row.text : "");
    excerpt.setAttribute("aria-label", "The part of the specification " + row.id + " came from");
    const change = document.createElement("input");
    change.type = "text";
    change.size = 60;
    change.id = "src_change_" + row.id;
    change.value = held ? held.change : "";
    change.setAttribute("aria-label", "What changed in " + row.id + " and what was left out");
    for(const field of [excerpt, change]){ field.addEventListener("input", () => { sourcesEdited = true; }); }
    item.append(heading, excerpt, change);
    host.append(item);
  }
}
function proposeRequirementSources(){
  sourcesEdited = true;
  call("/api/proposals", {field: "requirement_sources", value: sourceItems().map(sourceRecord), actor: actor()});
}
function renderProvenance(p){
  const host = document.getElementById("provenance");
  host.replaceChildren();
  if(!p){ return; }
  const line = document.createElement("p");
  line.textContent = p.source_sha256
    ? "Specification fingerprint: sha256:" + p.source_sha256 + " (" + p.source_characters + " characters). "
      + (p.bound ? "Every confirmed requirement says where it came from." : "Not yet bound.")
    : "No original specification is confirmed yet, so no BRD or contract can be made.";
  host.append(line);
  if(p.problems && p.problems.length){
    const list = document.createElement("ul");
    for(const problem of p.problems){ const item = document.createElement("li"); item.textContent = problem; list.append(item); }
    host.append("Still to resolve:", list);
  }
  if(p.uncovered && p.uncovered.length){
    const list = document.createElement("ul");
    for(const part of p.uncovered){
      const item = document.createElement("li");
      item.textContent = "line " + part.line + ", characters " + part.start + " to " + part.end
        + " (" + part.block + "): " + part.excerpt;
      list.append(item);
    }
    // One entry per Markdown block, or part of one (A-061). Forge cannot tell
    // context from a requirement nobody carried across, and says so.
    host.append("Unmapped source text: " + p.uncovered.length + " entries, " + p.uncovered_characters
                + " characters that no requirement record maps. An entry may be a heading, context "
                + "or a requirement nobody carried across; Forge cannot tell which, so read each one:", list);
  }
}
function act(url){ call(url, {actor: actor()}); }
function createProject(){ call("/api/project", {project_id: pid.value, project_name: pname.value, actor: actor()}); }
function proposeNeed(){ call("/api/proposals", {field: "intent", value: need.value, actor: actor()}); }
function proposeProvider(){ call("/api/proposals", {field: "provider", value: {name: provider.value}, actor: actor()}); }
async function deriveBrd(){
  const r = await authFetch("/api/brd", {method: "POST"});
  const data = await r.json().catch(() => ({}));
  text("notice", r.ok ? "BRD derived from the confirmed capsule." : ("Refused: " + (data.refused || JSON.stringify(data))));
  await refresh();
}
async function sharingPreview(){
  const r = await authFetch("/api/sharing-preview");
  text("share", JSON.stringify(await r.json(), null, 1));
}
const BUTTONS = {b_start: "start_tracking", b_confirm: "confirm_scope", b_build: "start_build",
                 b_retry: "retry", b_ready: "mark_ready"};
function renderJourney(s){
  const j = s.journey;
  if(s.finding){ text("stage", s.finding); text("status", ""); text("next", s.refused); }
  else if(!s.initialized){ text("stage", "no project"); text("status", ""); text("next", "Create a project to begin."); }
  else if(j.tracking === "absent"){ text("stage", "no lifecycle recorded"); text("status", ""); text("next", j.next); }
  else { text("stage", j.stage); text("status", j.status === "failed" ? "· FAILED" : "· active"); text("next", j.next); }
  // A recorded failure (A-056): the plain summary and the name of the check
  // that stopped the build first, the verbatim failure unchanged beneath.
  // The server decides all three sentences; the page renders them as text.
  const failure = document.getElementById("failure");
  failure.replaceChildren();
  if(j && j.failure){
    if(j.failure_summary){
      const plain = document.createElement("p");
      plain.textContent = j.failure_summary;
      failure.append(plain);
    }
    if(j.failure_check){
      const check = document.createElement("p");
      check.textContent = "Check that stopped the build: " + j.failure_check;
      failure.append(check);
    }
    const technical = document.createElement("p");
    technical.textContent = "Failure recorded: " + j.failure;
    failure.append(technical);
  }
  // The server decides what this says; the page renders the sentence it is
  // given. No comparison, no threshold and no stage name here: whether the
  // record still names the content in front of it is a question the journey
  // answered before this response was written.
  text("scope", (j && j.scope) ? j.scope.summary : "");
  const blockers = document.getElementById("blockers");
  blockers.replaceChildren();
  if(j && j.blockers && j.blockers.length){
    blockers.append("Still required:");
    const list = document.createElement("ul");
    for(const b of j.blockers){ const item = document.createElement("li"); item.textContent = b; list.append(item); }
    blockers.append(list);
  }
  const held = s.authority || {};
  text("authority", s.finding ? (s.restorable ? "does not match Forge's seal; it can be restored from the seal" : "—")
    : !s.initialized ? "—"
    : (held.build === "running" ? "sealed while the build runs; the store on disk is not consulted"
    : (held.anchor === "sealed" ? "sealed by Forge (currency not independently anchored"
        + (held.continuity === "process" ? "; unchanged since " + held.held_since + " in this run" : "")
        + ")" : "never sealed by Forge (legacy store)"))
    + (held.last_restoration ? " · restored from the seal: " + held.last_restoration.detail : ""));
  const actions = new Set((j && j.actions) || []);
  for(const [id, action] of Object.entries(BUTTONS)){ document.getElementById(id).disabled = !actions.has(action); }
  document.getElementById("b_brd").disabled = !s.initialized;
  document.getElementById("b_restore").disabled = !(s.finding && s.restorable);
}
async function refreshBuild(){
  const b = await authFetch("/api/build").then(json);
  let line = b.status;
  if(b.status === "finished"){ line += b.accepted ? " · accepted by the flow" : " · not accepted by the flow"; }
  if(b.status === "failed"){ line += " · " + b.error; }
  if(b.lifecycle){ line += b.lifecycle.recorded ? ` · lifecycle recorded at ${b.lifecycle.stage} (${b.lifecycle.status})`
                                                : ` · lifecycle NOT recorded: ${b.lifecycle.error}`; }
  text("build", line);
  if(b.status === "running"){ setTimeout(refresh, 2000); }
}
// The provider options and the proposal rows are built with DOM APIs and
// textContent, never a markup-string template (F15): store content -- a capsule
// identifier, a provider name -- is DATA on this origin, and a page that spun
// it into markup would let the store decide what script runs here.
function renderProviders(providers){
  const sel = document.getElementById("provider");
  sel.replaceChildren();
  for(const p of (providers || [])){
    const option = document.createElement("option");
    option.textContent = p;
    option.value = p;
    sel.append(option);
  }
}
function proposalButton(label, url){
  const button = document.createElement("button");
  button.textContent = label;
  button.addEventListener("click", () => call(url, {actor: actor()}));
  return button;
}
function renderProposals(proposals){
  const host = document.getElementById("proposals");
  host.replaceChildren();
  const open = (proposals || []).filter(p => p.status === "open");
  if(!open.length){ host.textContent = "none"; return; }
  for(const p of open){
    const row = document.createElement("div");
    row.className = "prop";
    row.append(document.createTextNode(p.proposal_id + " · " + p.field + " · by " + p.author + " (" + p.kind + ") "));
    row.append(proposalButton("Confirm", "/api/proposals/" + p.proposal_id + "/confirm"));
    row.append(document.createTextNode(" "));
    row.append(proposalButton("Reject", "/api/proposals/" + p.proposal_id + "/reject"));
    host.append(row);
  }
}
async function refresh(){
  governance();
  const r = await authFetch("/api/state");
  const s = await r.json();
  document.getElementById("state").textContent = JSON.stringify(s, null, 1);
  renderJourney(s);
  renderProviders(s.providers);
  renderProposals(s.proposals);
  renderRequirementRows((s.authoritative || {}).requirements);
  renderSourceRows(s.authoritative || {});
  renderProvenance(s.source_provenance);
  await refreshBuild();
}
async function governance(){
  const g = await authFetch("/api/governance").then(json);
  if(g.refused){
    document.getElementById("gov_project_standing").textContent = "";
    document.getElementById("gov_project").textContent = "refused: " + g.refused;
    document.getElementById("gov_forge").textContent = "refused: " + g.refused;
    return;
  }
  const p = g.project || {};
  document.getElementById("gov_project_standing").textContent = p.standing || "";
  document.getElementById("gov_project").textContent =
    p.view || p.detail || ("not shown: " + (p.refused || "no project contract"));
  document.getElementById("gov_forge").textContent =
    (g.contracts || []).map(c => c.view).join("\\n\\n" + "=".repeat(60) + "\\n\\n");
}
async function runtime(){
  const r = await fetch("/api/runtime");
  if(!r.ok){ text("runtime", "runtime: started from a console, not by the Windows launcher"); return; }
  const d = await r.json();
  text("runtime", "runtime: running from " + d.bundle_root + " on port " + d.port + " (instance " + d.instance.slice(0, 8) + ")");
  document.getElementById("b_stop").disabled = false;
}
async function stopForge(){
  const r = await authFetch("/api/runtime/stop", {method: "POST", headers: {"content-type": "application/json"},
                                                  body: JSON.stringify({actor: actor()})});
  const d = await r.json().catch(() => ({}));
  text("notice", r.ok ? "Forge is stopping. Close this page; double-click Forge to start it again."
                      : ("Refused: " + (d.refused || JSON.stringify(d))));
}
// Reconnect asks the OWNING Forge process to open a fresh page with a new
// nonce; this page never receives the token that way, a browser window does.
// On the console path there are no runtime routes, so it says so.
async function reconnect(){
  const r = await fetch("/api/runtime/reopen", {method: "POST", credentials: "omit",
                                                headers: {"content-type": "application/json"}, body: "{}"});
  if(r.status === 404){
    text("session_msg", "This page was opened from a console. Start Forge again from that console.");
  } else if(r.status === 409){
    text("session_msg", "Forge was started without a browser and will not open one. Start Forge again from its launcher.");
  } else if(r.status === 429){
    text("session_msg", "Forge opened a page a moment ago. If you do not see it, wait ten seconds and press Reconnect again.");
  } else if(r.status === 503){
    text("session_msg", "Forge is running but could not open a browser on this computer. Start Forge again from its launcher.");
  } else if(r.ok){
    text("session_msg", "A fresh Forge page is opening. You can close this one.");
  } else {
    text("session_msg", "Could not reconnect just now. Start Forge again from its launcher.");
  }
}
async function boot(){
  const nonce = location.hash.replace(/^#/, "");
  if(nonce){
    // The fragment never reached the server. Strip it from the ADDRESS BAR and
    // from this entry of the SESSION history, then trade it for the bearer
    // exactly once. That is the reach of replaceState and no further: the
    // browser's own persistent history store may already have recorded the
    // navigated URL, fragment included, when this navigation committed; A-027
    // lists that store beside the browser handler's command line and states
    // the bound (a single-use nonce, dead after 120 s).
    history.replaceState(null, "", location.pathname + location.search);
    const r = await fetch("/api/session/redeem", {method: "POST", credentials: "omit",
                                                  headers: {"content-type": "application/json"},
                                                  body: JSON.stringify({nonce: nonce})});
    if(r.ok){ token = (await r.json()).token || null; }
  }
  if(token){
    document.getElementById("nosession").hidden = true;
    document.getElementById("app").hidden = false;
    refresh(); runtime();
  } else {
    document.getElementById("app").hidden = true;
    document.getElementById("nosession").hidden = false;
  }
}
window.addEventListener("beforeunload", (event) => {
  if(token){ event.preventDefault(); event.returnValue = ""; }
});
boot();
</script>
"""
# The schema's bound on requirement numbers, written into the page so its
# row chooser and the capsule cannot disagree (A-048, Codex P2 4336275226).
_PAGE = _PAGE.replace("__REQUIREMENT_NUMBER_LIMIT__", str(REQUIREMENT_NUMBER_LIMIT))
