import asyncio
import concurrent.futures
import hmac
import json
import os
import re
import threading
import time
import uuid
from typing import Annotated, Any, Callable, List, Optional

import structlog
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.security import (
    HTTPAuthorizationCredentials,
    HTTPBasic,
    HTTPBasicCredentials,
    HTTPBearer,
)
from prometheus_client import CONTENT_TYPE_LATEST, REGISTRY, generate_latest
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from slowapi.util import get_remote_address
from starlette.exceptions import HTTPException as StarletteHTTPException

from orto import only_cleaners_failed, output_state, scan_output, scan_prompt
from orto.agent_guard import AgentGuard
from orto.agent_guard.guard import Decision, tool_label
from orto.audit import AuditLog, record_decision, register_reasons
from orto.audit.proof import MonthlyReports
from orto.input_scanners.base import Scanner as InputScanner
from orto.job_card import money_hold, supplier_limits as supplier_limits_module
from orto.job_card.accounts import DEFAULT_FILE as ACCOUNTS_FILE, AccountStore
from orto.job_card.alerts import DEFAULT_FILE as ALERTS_FILE, Alerts, AlertStore
from orto.job_card.approvals import (
    DEFAULT_FILE as APPROVALS_FILE,
    SENSITIVE_MARK_START,
    ApprovalError,
    ApprovalStore,
)
from orto.job_card.card import JobCard
from orto.job_card.card_changes import DEFAULT_FILE as CHANGES_FILE, CardChanges, Waiting
from orto.job_card.check_switches import DEFAULT_FILE as CHECK_SWITCHES_FILE, CheckSwitches
from orto.job_card.limits import DEFAULT_FILE as LIMITS_FILE, LimitError, LimitStore
from orto.job_card.owner_notes import DEFAULT_FILE as NOTES_FILE, OwnerNotes
from orto.job_card.page_logins import DEFAULT_FILE as LOGINS_FILE, PageLoginStore
from orto.job_card.profile import DEFAULT_FILE as PROFILE_FILE, Profile
from orto.job_card.rules import (
    REPLY_HELD_MARK,
    policy_only_money_decision,
    readable_summary,
    unknown_helper_decision,
)
from orto.job_card.supplier_limits import (
    DEFAULT_FILE as SUPPLIER_LIMITS_FILE,
    DamagedSupplierLimits,
    SupplierLimits,
)
from orto.job_card.switch_on import (
    DEFAULT_FILE as SWITCHED_FILE,
    STORE_DAMAGED,
    TOKEN_PREFIX,
    SwitchedOn,
    SwitchError,
    SwitchOnStore,
)
from orto.job_card.templates import FOLDER as NEW_CARDS_FOLDER
from orto.job_card.trusted_payees import DEFAULT_FILE as PAYEES_FILE, PayeeError, TrustedPayees
from orto.job_card.trusted_recipients import (
    DEFAULT_FILE as RECIPIENTS_FILE,
    DamagedRecipients,
    TrustedRecipients,
)
from orto.job_card.trusted_sites import DEFAULT_FILE as SITES_FILE, SiteError, TrustedSites
from orto.job_card.warning_words import DEFAULT_FILE as WARNING_WORDS_FILE, WarningWords
from orto.mailer import NoMailer, SmtpMailer
from orto.output_scanners.base import Scanner as OutputScanner
from orto.own_secrets import remember as remember_own_secret
from orto.util import message_checks_installed, needs_message_checks
from orto.vault import Vault
from orto.webpush import HttpPushSender

from . import approvals_page as page, dashboard
from .config import AuditConfig, AuthConfig, Config, get_config
from .otel import configure_otel, instrument_app
from .scanner import (
    InputIsInvalid,
    ascan_output,
    ascan_prompt,
    get_input_scanners,
    get_output_scanners,
    scanners_valid_counter,
)
from .schemas import (
    AllowOnceRequest,
    AnalyzeOutputRequest,
    AnalyzeOutputResponse,
    AnalyzePromptRequest,
    AnalyzePromptResponse,
    ApprovalAnswerRequest,
    CheckActionRequest,
    CheckActionResponse,
    OwnerPasswordRequest,
    PayeeRemoveRequest,
    PayeeTrustRequest,
    ScanOutputRequest,
    ScanOutputResponse,
    ScanPromptRequest,
    ScanPromptResponse,
    SiteRequest,
    SiteTrustRequest,
    TrustHeldRequest,
)
from .util import configure_logger
from .version import __version__

LOGGER = structlog.getLogger(__name__)
# the names the installed app is opened with (it only listens on this computer)
_LOCAL_NAME = re.compile(r"(?:127\.0\.0\.1|localhost|\[::1\])(?::[0-9]{1,5})?", re.IGNORECASE)
# Owner, Dec 7: held payments and held links are approved only on the dashboard
DASHBOARD_ONLY = (
    "Answer in the dashboard (PIN): a Yes (allow) is never given with the admin key. Log in "
    "to the dashboard and confirm with your PIN or password. No (block) still works here."
)
NO_OWNER_PASSWORD = (
    "The dashboard owner's password is needed with the admin key for this (owner_password)."
)
WRONG_OWNER_PASSWORD = "That owner password is not right. Nothing was changed."
NO_DASHBOARD_ACCOUNT = (
    "There is no dashboard account yet, so there is no owner password. Make the account "
    "first, then do this on the dashboard or with the admin key and the owner password."
)


def _drop_checks_without_software(config: Config) -> None:
    """Guard-only install (no torch/transformers): leave out the checks that need the message-check
    software, so the API starts. The dashboard only lists their names as "Coming soon"; the app
    never switches one on."""
    if message_checks_installed():
        return
    for side in ("input", "output"):
        kept = []
        for scanner in getattr(config, f"{side}_scanners") or []:
            if needs_message_checks(side, scanner.type):
                LOGGER.warning(
                    "Check left out: the message checks are not part of this version yet.",
                    scanner=scanner.type,
                    side=side,
                )
            else:
                kept.append(scanner)
        setattr(config, f"{side}_scanners", kept)


def create_app() -> FastAPI:
    config_file = os.getenv("CONFIG_FILE", "./config/scanners.yml")
    if not config_file:
        raise ValueError("Config file is required")

    config = get_config(config_file)
    _drop_checks_without_software(config)
    log_level = config.app.log_level
    configure_logger(log_level, config.app.log_json)

    configure_otel(config.app.name, config.tracing, config.metrics)

    vault = Vault()
    input_scanners_func = _get_input_scanners_function(config, vault)
    output_scanners_func = _get_output_scanners_function(config, vault)

    if config.app.scan_fail_fast:
        LOGGER.debug("Scan fail_fast mode is enabled")

    app = FastAPI(
        title=config.app.name,
        description="API to run Orto scanners.",
        debug=False,  # never send tracebacks to clients, whatever the log level
        version=__version__,
        # the docs pages never exist, whatever the log level
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    register_routes(app, config, input_scanners_func, output_scanners_func)

    instrument_app(app)

    return app


def _same_secret(given: str | None, expected: str | None) -> bool:
    """Constant-time comparison (hmac.compare_digest) of two secrets."""
    return hmac.compare_digest((given or "").encode("utf-8"), (expected or "").encode("utf-8"))


DUPLICATE_KEY = (
    "Blocked: the request names the same field twice, so Orto cannot tell which value is meant."
)
register_reasons([DUPLICATE_KEY])


class _DuplicateKey(ValueError):
    pass


def _no_duplicate_keys(pairs: list) -> dict:
    out: dict = {}
    for key, value in pairs:
        if key in out:
            raise _DuplicateKey()
        out[key] = value
    return out


def _has_duplicate_keys(raw: bytes) -> bool:
    """True when any JSON object in the body repeats a key (last-wins would hide one)."""
    try:
        json.loads(raw, object_pairs_hook=_no_duplicate_keys)
    except _DuplicateKey:
        return True
    except ValueError:
        return False  # not JSON: normal validation answers
    return False


WRONG_TOKEN_LIMIT = 20  # wrong tokens from one address ...
WRONG_TOKEN_WINDOW = 300  # ... within 5 minutes ...
WRONG_TOKEN_LOCK = 300  # ... lock that address out for 5 minutes (429)
TOO_MANY_WRONG = "Too many wrong tokens from this address. Try again in 5 minutes."


class TokenGuesses:
    """Counts wrong API tokens per address. After 20 in 5 minutes the address gets 429 for
    5 minutes. Per app, in memory only; a restart clears it."""

    MAX_ADDRESSES = 10000

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self.clock = clock
        self.fails: dict[str, list[float]] = {}
        self.locked: dict[str, float] = {}
        self.lock = threading.Lock()

    def is_locked(self, who: str) -> bool:
        with self.lock:
            until = self.locked.get(who)
            if until is None:
                return False
            if self.clock() >= until:
                del self.locked[who]
                self.fails.pop(who, None)
                return False
            return True

    def failed(self, who: str) -> None:
        now = self.clock()
        with self.lock:
            if len(self.fails) >= self.MAX_ADDRESSES and who not in self.fails:
                for key in [
                    k for k, v in self.fails.items() if not v or now - v[-1] > WRONG_TOKEN_WINDOW
                ]:
                    del self.fails[key]
                if len(self.fails) >= self.MAX_ADDRESSES:
                    return  # table full of fresh guessers: keep what we have
            recent = [t for t in self.fails.get(who, []) if now - t < WRONG_TOKEN_WINDOW]
            recent.append(now)
            self.fails[who] = recent
            if len(recent) >= WRONG_TOKEN_LIMIT:
                self.locked[who] = now + WRONG_TOKEN_LOCK


def _address_of(request: Request, trust_forwarded: bool) -> str:
    """The caller's address. X-Forwarded-For counts only when the config says so (then its
    last entry, the one our own proxy added)."""
    if trust_forwarded:
        last = request.headers.get("x-forwarded-for", "").split(",")[-1].strip()
        if last:
            return last
    return request.client.host if request.client else "unknown"


def _check_auth_function(auth_config: AuthConfig) -> callable:
    async def check_auth_noop() -> bool:
        return True

    insecure = os.getenv("ORTO_INSECURE_NO_AUTH") == "1" or bool(
        auth_config and auth_config.insecure_disable
    )
    if insecure:
        LOGGER.warning(
            "AUTHENTICATION IS DISABLED (insecure opt-out): the API is open to everyone "
            "who can reach it. Do not use this in production."
        )
        check_auth_noop.verify_request = _noop_verify
        return check_auth_noop

    configured = bool(auth_config) and (
        (auth_config.type == "http_bearer" and auth_config.token)
        or (auth_config.type == "http_basic" and auth_config.username and auth_config.password)
    )
    if not configured:
        raise ValueError(
            "Authentication is not configured, refusing to start. Set an auth token, e.g. "
            "export AUTH_TOKEN='<long-random-secret>' with `auth: {type: http_bearer, "
            "token: ${AUTH_TOKEN:}}` in the config file. To run without auth on purpose "
            "(NOT recommended), set `auth: {insecure_disable: true}` or ORTO_INSECURE_NO_AUTH=1."
        )

    if auth_config.type == "http_bearer":
        scheme = HTTPBearer()
        credentials_type = Annotated[HTTPAuthorizationCredentials, Depends(scheme)]
    elif auth_config.type == "http_basic":
        scheme = HTTPBasic()
        credentials_type = Annotated[HTTPBasicCredentials, Depends(scheme)]
    else:
        raise ValueError(f"Invalid auth type: {auth_config.type}")

    guesses = TokenGuesses()
    trust_forwarded = bool(auth_config.trust_forwarded)

    async def check_auth(credentials: credentials_type, request: Request) -> bool:
        who = _address_of(request, trust_forwarded)
        if guesses.is_locked(who):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=TOO_MANY_WRONG,
                headers={"Retry-After": str(WRONG_TOKEN_LOCK)},
            )
        if auth_config.type == "http_bearer":
            if not _same_secret(credentials.credentials, auth_config.token):
                guesses.failed(who)
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API key"
                )
        elif auth_config.type == "http_basic":
            user_ok = _same_secret(credentials.username, auth_config.username)
            password_ok = _same_secret(credentials.password, auth_config.password)
            if not (user_ok and password_ok):
                guesses.failed(who)
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid Username or Password",
                )

        return True

    async def verify_request(request: Request) -> bool:
        """The same admin check, called by hand (for endpoints that also take helper tokens)."""
        return await check_auth(await scheme(request), request)

    check_auth.verify_request = verify_request
    return check_auth


async def _noop_verify(request: Request) -> bool:
    return True


def _get_input_scanners_function(config: Config, vault: Vault) -> Callable:
    scanners = []
    if not config.app.lazy_load:
        LOGGER.debug("Loading input scanners")
        scanners = get_input_scanners(config.input_scanners, vault)

    def get_cached_scanners() -> List[InputScanner]:
        nonlocal scanners

        if not scanners and config.app.lazy_load:
            LOGGER.debug("Lazy loading input scanners")
            scanners = get_input_scanners(config.input_scanners, vault)

        return scanners

    return get_cached_scanners


def _get_output_scanners_function(config: Config, vault: Vault) -> Callable:
    scanners = []
    if not config.app.lazy_load:
        LOGGER.debug("Loading output scanners")
        scanners = get_output_scanners(config.output_scanners, vault)

    def get_cached_scanners() -> List[OutputScanner]:
        nonlocal scanners

        if not scanners and config.app.lazy_load:
            LOGGER.debug("Lazy loading output scanners")
            scanners = get_output_scanners(config.output_scanners, vault)

        return scanners

    return get_cached_scanners


SCAN_PASSED = "All scanners passed."
SCAN_BLOCKED = "Blocked by one or more scanners (names in rule)."
SCAN_CLEANED = "allowed_cleaned: private data was blanked out, the rest was let through."
register_reasons([SCAN_PASSED, SCAN_BLOCKED, SCAN_CLEANED])


def _open_audit(audit_config: AuditConfig) -> AuditLog | None:
    if not audit_config.enabled:
        LOGGER.warning("Logbook (audit log) is turned off")
        return None
    return AuditLog(
        audit_config.path,
        audit_config.retention_days,
        audit_config.key_path,
        important_days=audit_config.important_days,
    )


def _audit_scan(
    audit: AuditLog | None,
    http_request: Request,
    check: str,
    scores: dict,
    failed: list,
    content: str,
    cleaned: bool = False,
) -> None:
    """One logbook record for a scan; never raises, never changes the scan result."""
    failed = sorted(set(failed))
    reason = SCAN_CLEANED if cleaned else SCAN_BLOCKED if failed else SCAN_PASSED
    record_decision(
        audit,
        content=content,
        check=check,
        allowed=cleaned or not failed,
        reason=reason,
        rule=("allowed_cleaned:" if cleaned else "") + ",".join(failed),
        risk=max([float(v) for v in scores.values()], default=0.0),
        request_id=getattr(http_request.state, "request_id", ""),
        subject=f"{len(scores)} scanners",
    )


def _suppress(scanners: list, names: list | None, locked: list) -> tuple[list, list]:
    """The scanners minus the ones a request asks to skip. Scanners on the config's
    `unsuppressable_scanners` list always run; their names come back as ignored."""
    names = set(names or [])
    if names:
        LOGGER.debug("Suppressing scanners", scanners=sorted(names))
    ignored = sorted(names & set(locked))
    return [s for s in scanners if type(s).__name__ not in names - set(locked)], ignored


def _clean(scanners: list, failed: list, prompt: str, output: str) -> str:
    """The output with the findings of the failed (cleaning) scanners blanked."""
    for scanner in scanners:
        if type(scanner).__name__ in failed:
            output, _, _ = scanner.scan(prompt, output)
    return output


def _helper_tokens(config: Config, helper_guards: dict) -> list[tuple[str, frozenset]]:
    """Helper tokens from the config: each may only act for its listed helper ids."""
    tokens: list[tuple[str, frozenset]] = []
    for entry in config.helper_tokens:
        helpers = frozenset(h.lower() for h in entry.helpers)
        if len(entry.token) < 16:
            raise ValueError("helper_tokens: each token must be at least 16 characters")
        if not helpers:
            raise ValueError("helper_tokens: each token needs at least one helper id")
        if len(helpers) > 1:  # review finding 17: the AI could pick the looser card
            raise ValueError(
                "helper_tokens: each token may act for one helper only (give each helper "
                f"its own token; this one lists {sorted(helpers)})"
            )
        unknown = sorted(h for h in helpers if h not in helper_guards)
        if unknown:
            raise ValueError(f"helper_tokens: no assistant rules for helper(s) {unknown}")
        admin = config.auth.token if config.auth else None
        if any(_same_secret(entry.token, t) for t, _ in tokens) or _same_secret(entry.token, admin):
            raise ValueError("helper_tokens: every token must be different (also from auth)")
        tokens.append((entry.token, helpers))
    if helper_guards and not tokens:
        raise ValueError("job_cards need helper_tokens (each helper gets its own token)")
    return tokens


def _bearer_of(request: Request) -> str | None:
    scheme, _, value = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not value.strip():
        return None
    return value.strip()


def _open_switched_on(config: Config, audit: AuditLog | None) -> SwitchOnStore | None:
    """The store of assistants switched on from the dashboard (next to the logbook, like
    the new cards). None when the config turns it off or there is no logbook."""
    if not config.dashboard.switch_on or audit is None:
        return None
    place = os.path.dirname(os.path.abspath(audit.path))
    return SwitchOnStore(
        os.path.join(place, SWITCHED_FILE), os.path.join(place, NEW_CARDS_FOLDER), audit=audit
    )


def _helper_token_of(request: Request, tokens: list[tuple[str, frozenset]]) -> frozenset | None:
    """The helper ids bound to the request's bearer token, or None if it is no helper token."""
    scheme, _, value = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not value:
        return None
    found = None
    for token, helpers in tokens:  # compare with every token (constant time per token)
        if _same_secret(value.strip(), token):
            found = helpers
    return found


class _CorsExceptApprovals:
    """CORS for the API, but never for the /approvals page or the /dashboard."""

    def __init__(self, app, **options) -> None:
        self.app = app
        self.cors = CORSMiddleware(app, **options)

    async def __call__(self, scope, receive, send) -> None:
        path = scope.get("path", "") if scope["type"] == "http" else ""
        if path in ("/approvals", "/dashboard") or path.startswith(("/approvals/", "/dashboard/")):
            await self.app(scope, receive, send)
        else:
            await self.cors(scope, receive, send)


def _open_approvals(config: Config, audit: AuditLog | None) -> ApprovalStore:
    """One store for every helper's waiting actions (default: next to the logbook)."""
    path = config.approvals.path
    if path is None and audit is not None:
        path = os.path.join(os.path.dirname(os.path.abspath(audit.path)), APPROVALS_FILE)
    return ApprovalStore(path, seconds=config.approvals.minutes * 60, audit=audit)


def _open_limits(audit: AuditLog | None) -> LimitStore:
    """One store of the money limits in force for every helper (next to the logbook)."""
    if audit is None:  # nothing kept: a card with money lines refuses to start on its own
        return LimitStore(None, memory_only=True)
    path = os.path.join(os.path.dirname(os.path.abspath(audit.path)), LIMITS_FILE)
    return LimitStore(path, audit=audit)


def _open_card_changes(audit: AuditLog | None) -> CardChanges | None:
    """The record of every assistant's rules as last applied (a looser change to a rules
    file waits 24 hours), next to the logbook. None without a logbook (cards apply as
    they are written)."""
    if audit is None:
        return None
    path = os.path.join(os.path.dirname(os.path.abspath(audit.path)), CHANGES_FILE)
    return CardChanges(path, audit=audit)


def _open_owner_notes(audit: AuditLog | None) -> OwnerNotes:
    """The owner's notes on the Changes map, next to the logbook (memory only without one)."""
    if audit is None:
        return OwnerNotes(None, memory_only=True)
    return OwnerNotes(os.path.join(os.path.dirname(os.path.abspath(audit.path)), NOTES_FILE), audit)


def _open_profile(audit: AuditLog | None) -> Profile:
    """The owner's optional name/company and problem notes, next to the logbook."""
    if audit is None:
        return Profile(None, memory_only=True)
    return Profile(os.path.join(os.path.dirname(os.path.abspath(audit.path)), PROFILE_FILE), audit)


def _open_sites(audit: AuditLog | None) -> TrustedSites:
    """One store of the trusted and blocked websites ("only my links"), next to the
    logbook (memory only without one: only the assistant rules' websites are trusted)."""
    if audit is None:
        from orto.job_card.rules import SITES_MEMORY_ONLY

        LOGGER.warning(SITES_MEMORY_ONLY)
        return TrustedSites(None, memory_only=True)
    path = os.path.join(os.path.dirname(os.path.abspath(audit.path)), SITES_FILE)
    return TrustedSites(path, audit=audit)


def _open_payees(audit: AuditLog | None) -> TrustedPayees:
    """One store of the trusted payees ("only my payees"), next to the logbook (memory
    only without one: every payment of such a card waits for a person after a restart)."""
    if audit is None:
        return TrustedPayees(None, memory_only=True)
    path = os.path.join(os.path.dirname(os.path.abspath(audit.path)), PAYEES_FILE)
    return TrustedPayees(path, audit=audit)


def _open_supplier_limits(audit: AuditLog | None) -> SupplierLimits | DamagedSupplierLimits:
    """The limits of each trusted supplier, next to the logbook (memory only without one).
    A damaged file is not a crash: the limits are ignored and every payment to a trusted
    supplier waits for a person; the dashboard says so."""
    if audit is None:
        return SupplierLimits(None, memory_only=True)
    path = os.path.join(os.path.dirname(os.path.abspath(audit.path)), SUPPLIER_LIMITS_FILE)
    try:
        store = SupplierLimits(path, audit=audit)
        store.overview()
    except ValueError as exc:
        LOGGER.error(
            "Supplier limits store is damaged: every supplier payment waits", error=str(exc)
        )
        return DamagedSupplierLimits(str(exc))
    return store


def _open_recipients(audit: AuditLog | None) -> TrustedRecipients | DamagedRecipients:
    """One store of the trusted email addresses ("replies only to the customer"), next to
    the logbook (memory only without one: after a restart nothing is trusted). A damaged
    file is not a crash: nothing is trusted (every message to someone other than the
    customer waits) and the dashboard says so (`python -m orto reset-store recipients`)."""
    if audit is None:
        return TrustedRecipients(None, memory_only=True)
    path = os.path.join(os.path.dirname(os.path.abspath(audit.path)), RECIPIENTS_FILE)
    store = TrustedRecipients(path, audit=audit)
    try:
        store.overview()
    except ValueError as exc:
        LOGGER.error("Trusted recipient store is damaged: nothing is trusted", error=str(exc))
        return DamagedRecipients()
    return store


def _open_check_switches(audit: AuditLog | None) -> CheckSwitches | None:
    """The On/Off of the optional checks, next to the logbook (memory only without one: after
    a restart every check is on). A damaged store is not an error here: None, so every check
    stays ON and the dashboard says so (`python -m orto reset-store check_switches`)."""
    try:
        if audit is None:
            return CheckSwitches(None, memory_only=True)
        path = os.path.join(os.path.dirname(os.path.abspath(audit.path)), CHECK_SWITCHES_FILE)
        return CheckSwitches(path, audit=audit)
    except Exception as exc:  # noqa: BLE001 (damaged, unreadable: fail safe)
        LOGGER.error("Check switches store is damaged: every check stays on", error=str(exc))
        return None


def _open_warning_words(audit: AuditLog | None) -> WarningWords | None:
    """The owner's warning words, next to the logbook (memory only without one: after a
    restart the starter list applies). A damaged store is not an error here: None, so the
    starter list applies and the dashboard says so (`python -m orto reset-store
    warning_words`)."""
    try:
        if audit is None:
            return WarningWords(None, memory_only=True)
        path = os.path.join(os.path.dirname(os.path.abspath(audit.path)), WARNING_WORDS_FILE)
        return WarningWords(path, audit=audit)
    except Exception as exc:  # noqa: BLE001 (damaged, unreadable: fail safe)
        LOGGER.error("Warning words store is damaged: the starter list applies", error=str(exc))
        return None


def _open_page_logins(config: Config, audit: AuditLog | None) -> PageLoginStore:
    """Logins and "Are you sure?" steps of the /approvals page (next to the approvals
    store or the logbook; memory only when neither has a file)."""
    place = None
    if config.approvals.path is not None:
        place = os.path.dirname(os.path.abspath(config.approvals.path))
    elif audit is not None:
        place = os.path.dirname(os.path.abspath(audit.path))
    if place is None:
        return PageLoginStore(None)
    store = PageLoginStore(os.path.join(place, LOGINS_FILE), audit=audit)
    # a changed admin token logs everyone out (logins made with an old token must not live on)
    store.bind_admin(config.auth.token if config.auth else None, audit)
    return store


def _store_place(config: Config, audit: AuditLog | None) -> str | None:
    if config.approvals.path is not None:
        return os.path.dirname(os.path.abspath(config.approvals.path))
    if audit is not None:
        return os.path.dirname(os.path.abspath(audit.path))
    return None


def _open_accounts(config: Config, audit: AuditLog | None) -> AccountStore:
    """The business's own dashboard login (next to the other stores; memory only when
    there is no place for files)."""
    path = config.dashboard.path
    if path is None:
        place = _store_place(config, audit)
        path = os.path.join(place, ACCOUNTS_FILE) if place is not None else None
    return AccountStore(path, audit=audit)


def _open_alerts(config: Config, audit: AuditLog | None, sender: Any = None) -> Alerts | None:
    """Phone/PC alerts for the dashboard owner (next to the other stores; memory only when
    there is no place for files). None when the dashboard or alerts are off."""
    if not (config.dashboard.enabled and config.dashboard.alerts):
        return None
    place = _store_place(config, audit)
    store = AlertStore(os.path.join(place, ALERTS_FILE) if place is not None else None, audit)
    contact = config.dashboard.push_contact or config.dashboard.site_url or ""
    if not contact.startswith(("mailto:", "https://")):
        contact = "mailto:alerts@orto.invalid"
    return Alerts(store, sender if sender is not None else HttpPushSender(), contact)


def _mailer_of(config: Config):
    smtp = config.dashboard.smtp
    if smtp is None:
        return NoMailer()
    return SmtpMailer(
        smtp.host, smtp.port, smtp.username, smtp.password, smtp.from_address, smtp.security
    )


def _register_approval_routes(
    app: FastAPI,
    config: Config,
    check_auth: Callable,
    helper_tokens: list,
    store: ApprovalStore,
    limits: LimitStore,
    logins: PageLoginStore,
    accounts: AccountStore | None = None,
    sites: TrustedSites | None = None,
    payees: TrustedPayees | None = None,
) -> None:
    """Admin-only answers to waiting actions and pending limit raises: JSON API and the
    /approvals page (every choice on the page goes through an "Are you sure?" step)."""
    sessions = logins
    confirms = logins
    auth = config.auth
    page_login_works = check_auth.verify_request is not _noop_verify and auth is not None
    basic = bool(auth) and auth.type == "http_basic"

    async def admin_only(request: Request) -> None:
        if _helper_token_of(request, helper_tokens) is not None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, detail="Only the admin may answer."
            )
        await check_auth.verify_request(request)

    def html(text: str, code: int = 200) -> HTMLResponse:
        return HTMLResponse(text, status_code=code, headers=page.HEADERS)

    def dashboard_only(approval_id: Any) -> bool:
        """Owner, Dec 7: a payment held by "only my payees" or an action held by "only my
        links" is approved only on the dashboard (PIN, account or link reason shown), never
        with the admin key. A store that cannot be read counts as held (fail closed)."""
        try:
            return bool(
                (sites is not None and sites.is_held(approval_id))
                or (payees is not None and payees.is_held(approval_id))
                or any(
                    i["approval_id"] == approval_id
                    and (REPLY_HELD_MARK in i["summary"] or SENSITIVE_MARK_START in i["summary"])
                    for i in store.pending()
                )
            )
        except Exception as exc:
            LOGGER.error("Held check failed", error_type=type(exc).__name__)
            return True

    def to_page(done: str = "") -> RedirectResponse:
        target = "/approvals" + (f"?done={done}" if done else "")
        return RedirectResponse(target, status_code=status.HTTP_303_SEE_OTHER, headers=page.HEADERS)

    def same_site(request: Request) -> bool:
        """A page POST must come from this page: Origin (if sent) is this site, and the
        browser's Sec-Fetch-Site (if sent) says same-origin (or none: typed by the person)."""
        fetch_site = request.headers.get("sec-fetch-site")
        if fetch_site is not None and fetch_site not in ("same-origin", "none"):
            return False
        origin = request.headers.get("origin")
        if origin is None:
            return True
        host = request.headers.get("host", "")
        schemes = {request.url.scheme} | ({"https"} if config.approvals.secure_cookie else set())
        return any(_same_secret(origin, f"{s}://{host}") for s in schemes) and bool(host)

    def refused_page() -> HTMLResponse:
        LOGGER.warning("Approvals page: request from another site refused")
        return html(page.render_login(("bad", "Please use this page itself."), basic), 403)

    def client_ip(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    def moved() -> bool:
        """Once the business made its own dashboard account, the admin token no longer
        logs in to this page: choices are made on /dashboard (own login + two-step). The
        admin token keeps working for the JSON API (automation)."""
        return accounts is not None and accounts.exists()

    def moved_page() -> HTMLResponse:
        return html(page.render_moved(), 403)

    async def owner_password_ok(request: Request, given: Any) -> None:
        """Admin key + the dashboard owner's password (Owner, Dec 7). Refuses with a plain
        message. Wrong passwords count toward the account's own lockout (the same counters
        as the dashboard); the password is compared in constant time by the account store
        and is never logged or returned."""
        if accounts is None or not await asyncio.to_thread(accounts.exists):
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=NO_DASHBOARD_ACCOUNT)
        if type(given) is not str or not given:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=NO_OWNER_PASSWORD)
        wait = HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many wrong passwords. Please wait a few minutes and try again.",
        )
        bucket = "api:" + client_ip(request)
        if await asyncio.to_thread(accounts.account_busy):
            raise wait
        if not await asyncio.to_thread(accounts.try_start, bucket):
            raise wait
        if not await asyncio.to_thread(accounts.verify_password, given):
            await asyncio.to_thread(accounts.account_failed)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail=WRONG_OWNER_PASSWORD
            )
        await asyncio.to_thread(accounts.succeeded, bucket, False)

    async def trust_started(result: Any) -> Any:
        await asyncio.to_thread(accounts.note_admin_key_trust)
        return result

    def login_ok(form: dict) -> bool:
        if not page_login_works:
            return False
        if basic:
            user_ok = _same_secret(form.get("username"), auth.username)
            password_ok = _same_secret(form.get("password"), auth.password)
            return user_ok and password_ok
        return _same_secret(form.get("token"), auth.token)

    @app.get("/approvals/pending", tags=["Approvals"])
    async def read_pending_approvals(request: Request):
        await admin_only(request)
        return {"approvals": await asyncio.to_thread(store.pending)}

    @app.post("/approvals/{approval_id}/answer", tags=["Approvals"])
    async def answer_approval(approval_id: str, body: ApprovalAnswerRequest, request: Request):
        await admin_only(request)
        if body.answer == "yes":  # Dec 13: a Yes is never given with the admin key
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=DASHBOARD_ONLY)
        try:
            return await asyncio.to_thread(store.answer, approval_id, body.answer == "yes")
        except ApprovalError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))

    # ---- "only my links": trusted and blocked websites (looser waits 24 hours) ----

    def site_call(func: Callable, *args: Any):
        try:
            return func(*args)
        except SiteError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))

    def held_waiting() -> list[dict[str, Any]]:
        """Held links whose approval still waits, with the action's summary."""
        waiting = {i["approval_id"]: i for i in store.pending()}
        out = []
        for item in sites.held():
            found = waiting.get(item["approval_id"])
            if found is not None:
                out.append({**item, "summary": found["summary"],
                            "seconds_left": found["seconds_left"]})  # fmt: skip
        return out

    def waiting_held(approval_id: str) -> dict[str, Any]:
        found = [i for i in held_waiting() if i["approval_id"] == approval_id]
        if not found:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="There is no such held link (already answered or expired).",
            )
        return found[0]

    if sites is not None:

        @app.get("/links/sites", tags=["Links"])
        async def read_sites(request: Request):
            await admin_only(request)
            return await asyncio.to_thread(site_call, sites.overview)

        @app.post("/links/trusted", tags=["Links"])
        async def trust_site(body: SiteTrustRequest, request: Request):
            """Start trusting a website (Owner, Dec 7): needs the admin key AND the dashboard
            owner's password (owner_password). Active after 24 hours, can be cancelled."""
            await admin_only(request)
            await owner_password_ok(request, body.owner_password)
            result = await asyncio.to_thread(
                site_call, sites.trust, body.host, body.move_from_blocked
            )
            return await trust_started(result)

        @app.post("/links/trusted/remove", tags=["Links"])
        async def untrust_site(body: SiteRequest, request: Request):
            """Take a website off the trusted list: at once."""
            await admin_only(request)
            return await asyncio.to_thread(site_call, sites.untrust, body.host)

        @app.post("/links/blocked", tags=["Links"])
        async def block_site(body: SiteRequest, request: Request):
            """Add a website to the blocked list: at once."""
            await admin_only(request)
            return await asyncio.to_thread(site_call, sites.block, body.host)

        @app.post("/links/blocked/remove", tags=["Links"])
        async def unblock_site(body: SiteTrustRequest, request: Request):
            """Start taking a website off the blocked list (Owner, Dec 7): needs the admin
            key AND the dashboard owner's password. Active after 24 hours, can be cancelled."""
            await admin_only(request)
            await owner_password_ok(request, body.owner_password)
            result = await asyncio.to_thread(site_call, sites.unblock, body.host)
            return await trust_started(result)

        @app.post("/links/pending/{change_id}/cancel", tags=["Links"])
        async def cancel_site_change(change_id: str, request: Request):
            await admin_only(request)
            return await asyncio.to_thread(site_call, sites.cancel, change_id)

        @app.get("/links/held", tags=["Links"])
        async def read_held_links(request: Request):
            """Actions blocked by 'only my links', each with both choices."""
            await admin_only(request)
            return {"held": await asyncio.to_thread(site_call, held_waiting)}

        @app.post("/links/held/{approval_id}/allow-once", tags=["Links"])
        async def allow_held_once(approval_id: str, body: AllowOnceRequest, request: Request):
            """Refused (Owner, Dec 7): a held link is allowed once only on the dashboard
            (PIN), never with the admin key."""
            await admin_only(request)
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=DASHBOARD_ONLY)

        @app.post("/links/held/{approval_id}/trust", tags=["Links"])
        async def trust_held(approval_id: str, body: TrustHeldRequest, request: Request):
            """ "Always trust this website" (Owner, Dec 7): needs the admin key AND the owner's
            password. Active after 24 hours, can be cancelled. Allowing the one action once
            stays on the dashboard."""
            await admin_only(request)
            await owner_password_ok(request, body.owner_password)
            held = await asyncio.to_thread(site_call, waiting_held, approval_id)
            hosts = list(dict.fromkeys(held["on_blocked_list"] + held["hosts"]))

            def trust_all() -> list[dict[str, Any]]:
                made, error = [], None
                for host in hosts:  # the same steps as the dashboard
                    try:
                        move = host in held["on_blocked_list"] and body.move_from_blocked
                        made.append(sites.trust(host, move))
                    except SiteError as exc:  # noqa: PERF203
                        error = error or exc
                if not made and error is not None:
                    raise error
                return made

            return await trust_started({"changes": await asyncio.to_thread(site_call, trust_all)})

    # ---- "only my payees": trusted payees (adding one waits 24 hours) ----

    def payee_call(func: Callable, *args: Any):
        try:
            return func(*args)
        except PayeeError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))

    def payees_waiting() -> list[dict[str, Any]]:
        """Payments waiting because of their payee, with the action's summary."""
        waiting = {i["approval_id"]: i for i in store.pending()}
        return [
            {**item, "summary": waiting[item["approval_id"]]["summary"],
             "seconds_left": waiting[item["approval_id"]]["seconds_left"]}
            for item in payees.held()
            if item["approval_id"] in waiting
        ]  # fmt: skip

    if payees is not None:

        @app.get("/payees", tags=["Payees"])
        async def read_payees(request: Request):
            """Trusted payees and waiting adds (masked accounts only)."""
            await admin_only(request)
            return await asyncio.to_thread(payee_call, payees.overview)

        @app.post("/payees/trusted", tags=["Payees"])
        async def trust_payee(body: PayeeTrustRequest, request: Request):
            """Start trusting a payee (Owner, Dec 7): needs the admin key AND the dashboard
            owner's password. Active after 24 hours, can be cancelled."""
            await admin_only(request)
            await owner_password_ok(request, body.owner_password)
            result = await asyncio.to_thread(payee_call, payees.trust, body.account, body.name)
            return await trust_started(result)

        @app.post("/payees/trusted/remove", tags=["Payees"])
        async def remove_payee(body: PayeeRemoveRequest, request: Request):
            """Take a payee off the trusted list (also a waiting one): at once."""
            await admin_only(request)
            return await asyncio.to_thread(payee_call, payees.remove, body.payee_id)

        @app.post("/payees/pending/{payee_id}/cancel", tags=["Payees"])
        async def cancel_payee(payee_id: str, request: Request):
            await admin_only(request)
            return await asyncio.to_thread(payee_call, payees.cancel, payee_id)

        @app.get("/payees/held", tags=["Payees"])
        async def read_held_payments(request: Request):
            """Payments waiting because their payee is not trusted (masked accounts)."""
            await admin_only(request)
            return {"held": await asyncio.to_thread(payee_call, payees_waiting)}

        @app.post("/payees/held/{approval_id}/trust", tags=["Payees"])
        async def trust_held_payee(
            approval_id: str, request: Request, body: OwnerPasswordRequest | None = None
        ):
            """ "Always trust this payee" (Owner, Dec 7): needs the admin key AND the owner's
            password. Active after 24 hours, can be cancelled. Saying Yes to the waiting
            payment itself stays on the dashboard."""
            await admin_only(request)
            await owner_password_ok(request, body.owner_password if body else None)
            waiting = await asyncio.to_thread(payee_call, payees_waiting)
            if approval_id not in {i["approval_id"] for i in waiting}:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="There is no such waiting payment.",
                )
            result = await asyncio.to_thread(payee_call, payees.trust_held, approval_id)
            return await trust_started(result)

    @app.get("/limits/pending", tags=["Approvals"])
    async def read_pending_limits(request: Request):
        await admin_only(request)
        return {"pending": await asyncio.to_thread(limits.pending)}

    @app.post("/limits/pending/{raise_id}/cancel", tags=["Approvals"])
    async def cancel_pending_limit(raise_id: str, request: Request):
        await admin_only(request)
        try:
            return await asyncio.to_thread(limits.cancel, raise_id)
        except LimitError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))

    @app.get("/approvals", include_in_schema=False)
    async def approvals_page(request: Request, done: str = ""):
        if moved():
            return moved_page()
        csrf = sessions.csrf(request.cookies.get(page.COOKIE))
        if csrf is None:
            return html(page.render_login(basic=basic))
        message = {
            "yes": ("ok", "Done: the helper may now go ahead once."),
            "no": ("bad", "Done: the action stays blocked."),
            "gone": ("bad", "That one was already answered or has expired."),
            "cancelled": ("ok", "Done: the raise is cancelled; the old limit stays."),
            "dashboard": ("bad", DASHBOARD_ONLY),
        }.get(done)
        items = await asyncio.to_thread(store.pending)
        items = [{**i, "dashboard_only": dashboard_only(i["approval_id"])} for i in items]
        raises = await asyncio.to_thread(limits.pending)
        return html(page.render_list(items, csrf, message, raises))

    @app.post("/approvals/login", include_in_schema=False)
    async def approvals_login(request: Request):
        if not same_site(request):
            return refused_page()
        if moved():
            return moved_page()
        if not page_login_works:
            text = "This page needs the admin token to be turned on (auth in the config)."
            return html(page.render_login(("bad", text), basic), 403)
        ip = client_ip(request)
        if sessions.too_many_failures(ip):
            text = "Too many wrong logins. Wait a few minutes and try again."
            return html(page.render_login(("bad", text), basic), 429)
        form = page.parse_form(await request.body())
        if form is None or not login_ok(form):
            sessions.failed(ip)
            LOGGER.warning("Approvals page: wrong login")
            return html(page.render_login(("bad", "That did not work."), basic), 401)
        sessions.succeeded(ip)
        response = to_page()
        secure = config.approvals.secure_cookie or request.url.scheme == "https"
        response.set_cookie(
            page.COOKIE,
            sessions.new(),
            max_age=page.SESSION_SECONDS,
            path="/approvals",
            httponly=True,
            samesite="strict",
            secure=secure,
        )
        return response

    @app.post("/approvals/logout", include_in_schema=False)
    async def approvals_logout(request: Request):
        if not same_site(request):
            return refused_page()
        sid = request.cookies.get(page.COOKIE)
        form = page.parse_form(await request.body()) or {}
        if not sessions.csrf_ok(sid, form.get("csrf")):
            return html(page.render_login(("bad", "Please log in again."), basic), 403)
        sessions.drop(sid)
        response = to_page()
        response.delete_cookie(page.COOKIE, path="/approvals")
        return response

    async def approvals_form(request: Request, warning: str | None = None):
        """The same start of every approvals form post: (early response or None, sid, form)."""
        if not same_site(request):
            return refused_page(), None, {}
        if moved():
            return moved_page(), None, {}
        sid = request.cookies.get(page.COOKIE)
        form = page.parse_form(await request.body()) or {}
        if not sessions.csrf_ok(sid, form.get("csrf")):
            if warning:
                LOGGER.warning(warning)
            return html(page.render_login(("bad", "Please log in again."), basic), 403), sid, form
        return None, sid, form

    @app.post("/approvals/answer", include_in_schema=False)
    async def approvals_answer(request: Request):
        early, sid, form = await approvals_form(
            request, "Approvals page: answer without a valid login or CSRF token"
        )
        if early is not None:
            return early
        answer, aid = form.get("answer"), form.get("approval_id")
        found = [i for i in await asyncio.to_thread(store.pending) if i["approval_id"] == aid]
        if answer not in ("yes", "no") or not found:
            return to_page("gone")
        if answer == "yes" and await asyncio.to_thread(dashboard_only, aid):
            return to_page("dashboard")
        # nothing changes yet: first "Are you sure?"
        summary = readable_summary(found[0]["summary"])
        if answer == "yes":
            question = (
                f"Yes, allow: {summary} ({found[0]['helper_id']}). "
                "Your AI assistant may then do this action once."
            )
            button = f"Yes, allow {summary}"
        else:
            question = (
                f"No, block: {summary} ({found[0]['helper_id']}). "
                "The action is blocked: your AI assistant does not do it."
            )
            button = f"No, block {summary}"
        token = confirms.ask(sid, "approve" if answer == "yes" else "deny", aid)
        return html(page.render_confirm(question, button, answer, token, form["csrf"]))

    @app.post("/approvals/limits/cancel", include_in_schema=False)
    async def approvals_cancel_limit(request: Request):
        early, sid, form = await approvals_form(request)
        if early is not None:
            return early
        rid = form.get("raise_id")
        found = [i for i in await asyncio.to_thread(limits.pending) if i["raise_id"] == rid]
        if not found:
            return to_page("gone")
        item = found[0]
        question = (
            f"Cancel the raise of '{item['what']}' for {item['helper_id']} from {item['old']} "
            f"to {item['new']}? The old limit stays."
        )
        token = confirms.ask(sid, "cancel_limit", rid)
        return html(
            page.render_confirm(question, "Yes, cancel the raise", "no", token, form["csrf"])
        )

    @app.post("/approvals/confirm", include_in_schema=False)
    async def approvals_confirm(request: Request):
        early, sid, form = await approvals_form(request)
        if early is not None:
            return early
        taken = confirms.take(sid, form.get("confirm"))
        if taken is None:  # used, expired, another session's, or made up
            return to_page("gone")
        action, target = taken
        try:
            if action == "cancel_limit":
                await asyncio.to_thread(limits.cancel, target)
                return to_page("cancelled")
            if action == "approve" and await asyncio.to_thread(dashboard_only, target):
                return to_page("dashboard")
            await asyncio.to_thread(store.answer, target, action == "approve")
        except (ApprovalError, LimitError):
            return to_page("gone")
        return to_page("yes" if action == "approve" else "no")


def register_routes(
    app: FastAPI,
    config: Config,
    input_scanners_func: Callable,
    output_scanners_func: Callable,
    mailer=None,
    push_sender=None,
):
    # The API is used with a bearer token in the Authorization header, never with cookies,
    # so CORS never allows credentials. The /approvals page (the only cookie) gets no CORS.
    app.add_middleware(
        _CorsExceptApprovals,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["Authorization", "Content-Type"],
    )

    limiter = Limiter(key_func=get_remote_address, default_limits=[config.rate_limit.limit])
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
    if bool(config.rate_limit.enabled):
        app.add_middleware(SlowAPIMiddleware)

    check_auth = _check_auth_function(config.auth)
    audit = _open_audit(config.audit)
    check_switches = _open_check_switches(audit)
    warning_words = _open_warning_words(audit)
    agent_guard = AgentGuard(
        config.agent_guard, audit=audit, switch_store=check_switches, word_store=warning_words
    )  # bad policy -> fail at startup
    approvals = _open_approvals(config, audit)
    limits = _open_limits(audit)
    sites = _open_sites(audit)
    payees = _open_payees(audit)
    suppliers = _open_supplier_limits(audit) if supplier_limits_module.SUPPLIERS_LIVE else None
    recipients = _open_recipients(audit)
    alerts = _open_alerts(config, audit, push_sender)
    changes = _open_card_changes(audit)
    # before the cards sync limits
    approvals.notify = limits.notify = sites.notify = payees.notify = alerts
    recipients.notify = alerts
    if isinstance(suppliers, SupplierLimits):
        suppliers.notify = alerts
    if check_switches is not None:
        check_switches.notify = alerts
    if warning_words is not None:
        warning_words.notify = alerts
    if changes is not None:
        changes.notify = alerts
    if alerts is not None:  # what waits right now (ids stay inside Orto; pushes carry tags)
        alerts.watch("waiting", lambda: [a["approval_id"] for a in approvals.pending()])
        alerts.watch("limit_raise", lambda: [r["raise_id"] for r in limits.pending()])
        alerts.watch("payee_trust", lambda: [p["payee_id"] for p in payees.overview()["pending"]])
        if suppliers is not None:
            alerts.watch("supplier_limit", lambda: suppliers.waiting())
        alerts.watch("site_trust", lambda: [c["change_id"] for c in sites.overview()["pending"]])
        alerts.watch(
            "recipient_trust",
            lambda: (
                []
                if getattr(recipients, "damaged", False)
                else [r["recipient_id"] for r in recipients.overview()["pending"]]
            ),
        )
        if check_switches is not None:
            alerts.watch("check_off", lambda: check_switches.waiting())
        if warning_words is not None:
            alerts.watch("word_remove", lambda: warning_words.waiting())
        if changes is not None:
            alerts.watch("card_loosening", lambda: [c["raise_id"] for c in changes.pending()])
    switch_store = _open_switched_on(config, audit)
    loaded_cards = [JobCard.load(p) for p in config.job_cards]  # bad card -> fail at startup
    if changes is not None:  # a helper renamed in the files keeps its old rules (24 h)
        tokens = {h.lower(): e.token for e in config.helper_tokens for h in e.helpers}
        others = set(switch_store.overview()) if switch_store is not None else set()
        renames = changes.note_start(
            [(c.helper_id, c.source, tokens.get(c.helper_id)) for c in loaded_cards], others
        )
        for new_name, old_name in renames.items():
            if limits.path is not None:
                limits.inherit(old_name, new_name)
    helper_guards: dict[str, AgentGuard] = {}

    def build_guard(card: Any) -> AgentGuard:
        """A guard for one card, on the shared stores (config cards and switched-on cards)."""
        return AgentGuard(
            config.agent_guard,
            audit=audit,
            job_card=card,
            approval_store=approvals,
            limit_store=limits if limits.path is not None else None,
            site_store=sites,
            payee_store=payees,
            change_store=changes,
            recipient_store=recipients,
            switch_store=check_switches,
            word_store=warning_words,
            supplier_store=suppliers,
        )

    for card in loaded_cards:
        guard = build_guard(card)
        if guard.job_card.helper_id in helper_guards:  # ids are lowercase, so case cannot hide one
            raise ValueError(f"job_cards: helper '{guard.job_card.helper_id}' has two cards")
        helper_guards[guard.job_card.helper_id] = guard

    def give_alerts(guard: AgentGuard) -> None:
        """The stores a card opened itself get alerts too."""
        rules = guard._card_rules
        for store in (
            getattr(rules, "approvals", None),
            getattr(rules, "limits", None),
            getattr(rules, "sites", None),
            getattr(rules, "payees", None),
            getattr(rules, "recipients", None),
        ):
            if store is not None:
                store.notify = alerts

    for guard in helper_guards.values():
        give_alerts(guard)
    helper_tokens = _helper_tokens(config, helper_guards)
    auth_off = check_auth.verify_request is _noop_verify
    switched: SwitchedOn | None = None
    if switch_store is not None:
        switch_store.notify = alerts

        def make_guard(card: Any) -> AgentGuard | None:
            """The guard of a card switched on from the dashboard (same stores as the
            config's cards)."""
            if auth_off and card.asks_person:  # anyone could answer: never
                return None
            guard = build_guard(card)
            give_alerts(guard)
            return guard

        def card_check(card: Any) -> None:
            if auth_off and card.asks_person:
                raise SwitchError(
                    "This card needs a person's YES, but authentication is turned off on the "
                    "server, so anyone could answer. It cannot be switched on."
                )

        switched = SwitchedOn(
            switch_store, make_guard, set(helper_guards), card_check,
            changes=changes,
        )  # fmt: skip
    app.state.switched_on = switched
    admin_token = config.auth.token if config.auth else None
    # Orto's own keys: an action that would send one out is blocked (kept in memory only)
    for own in [admin_token] + [t for t, _h in helper_tokens]:
        remember_own_secret(own)
    if check_auth.verify_request is _noop_verify and any(
        g.job_card.asks_person for g in helper_guards.values()
    ):
        raise ValueError(
            "assistant rules needs a person's YES, but authentication is turned off: anyone could "
            "answer. Turn on the admin token (auth in the config), or remove the 'needs a "
            "person' lines. Refusing to start."
        )

    monthly_box: list[MonthlyReports] = []  # filled below, once the dashboard is known

    @app.middleware("http")
    async def add_request_id(http_request: Request, call_next):
        http_request.state.request_id = uuid.uuid4().hex  # never taken from the client
        if os.environ.get("ORTO_DESKTOP") == "1" and not _LOCAL_NAME.fullmatch(
            http_request.headers.get("host", "")
        ):  # a website that points its own name at this computer (DNS rebinding)
            return PlainTextResponse("Open Orto at http://127.0.0.1 on this computer.", 421)
        response = await call_next(http_request)
        response.headers["X-Request-ID"] = http_request.state.request_id
        if response.headers.get("content-type", "").startswith("application/json"):
            response.headers.setdefault("Cache-Control", "no-store")
            response.headers.setdefault("X-Content-Type-Options", "nosniff")
        if monthly_box and monthly_box[0].wants_try():  # the monthly report, once an hour
            threading.Thread(target=monthly_box[0].maybe_run, daemon=True).start()
        return response

    @app.get(
        "/audit",
        tags=["Audit"],
        description="Latest logbook records (newest first). No prompt, answer or argument "
        "text is stored.",
    )
    async def read_audit(
        _: Annotated[bool, Depends(check_auth)],
        allowed: Optional[bool] = None,
        check: Optional[str] = Query(default=None, max_length=40),
        since: Optional[str] = Query(default=None, max_length=40),
        until: Optional[str] = Query(default=None, max_length=40),
        limit: int = Query(default=100, ge=1, le=1000),
    ):
        if audit is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Logbook is off")
        try:
            records = await asyncio.to_thread(audit.query, allowed, check, since, until, limit)
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="since/until must be valid ISO times, e.g. 2026-12-01T00:00:00Z",
            )
        return {"records": records}

    @app.post(
        "/check/action",
        tags=["Agent"],
        response_model=CheckActionResponse,
        status_code=status.HTTP_200_OK,
        description="Check an AI agent's planned tool call before it runs. Deny by default; "
        "the action itself is never executed.",
    )
    async def submit_check_action(
        request: CheckActionRequest,
        http_request: Request,
    ) -> CheckActionResponse:
        # Who is asking: a helper token (bound to its helper ids) or the admin token.
        bound = _helper_token_of(http_request, helper_tokens)
        request_id = http_request.state.request_id

        async def refuse(decision: Decision) -> CheckActionResponse:
            if audit is not None:
                await asyncio.to_thread(
                    record_decision, audit, content=None, check="agent_action",
                    allowed=False, reason=decision.reason, rule=decision.rule,
                    risk=decision.risk, request_id=request_id,
                    subject=agent_guard._audit_subject(request.tool),
                )  # fmt: skip
            return CheckActionResponse(**decision.to_dict())

        dash = None  # (helper, guard) of an assistant switched on from the dashboard
        given = _bearer_of(http_request)
        if (
            bound is None
            and switched is not None
            and given is not None
            and given.startswith(TOKEN_PREFIX)
            and not _same_secret(given, admin_token)
        ):
            try:
                dash = await asyncio.to_thread(switched.guard_for_token, given)
            except ValueError:  # the store was changed outside Orto: block, never guess
                decision = Decision(
                    False, STORE_DAMAGED, "assistant_store_damaged", 0.7,
                    tool_label(request.tool),
                )  # fmt: skip
                return await refuse(decision)
            if dash is not None:
                bound = frozenset({dash[0]})
        if bound is None:
            await check_auth.verify_request(http_request)  # 401/403 if not the admin token
        if _has_duplicate_keys(await http_request.body()):
            decision = Decision(
                False, DUPLICATE_KEY, "duplicate_key", 0.7, tool_label(request.tool)
            )
            return await refuse(decision)
        helper_id = request.helper_id
        if helper_id is not None and helper_id.isascii():
            helper_id = helper_id.lower()
        guard = agent_guard
        if helper_guards or helper_id is not None or bound is not None:
            # With assistant rules, every check must name a helper that has a card (a helper
            # token never falls back to the policy-only guard).
            guard = helper_guards.get(helper_id) if helper_id is not None else None
            if guard is None and dash is not None and helper_id == dash[0]:
                guard = dash[1]
            if guard is not None and (bound is None or helper_id not in bound):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="This token may not act for this helper.",
                )
            if guard is None:
                decision = unknown_helper_decision(request.tool)
                if audit is not None:
                    await asyncio.to_thread(
                        record_decision,
                        audit,
                        content=None,
                        check="agent_action",
                        allowed=False,
                        reason=decision.reason,
                        rule=decision.rule,
                        risk=decision.risk,
                        request_id=request_id,
                        subject=agent_guard._audit_subject(request.tool),
                        helper_id=None
                        if helper_id is None
                        else audit.keyed_label("unknown helper", helper_id),
                    )
                return CheckActionResponse(**decision.to_dict())
        if guard is agent_guard:  # base policy only (no assistant rules): money is never allowed
            decision = policy_only_money_decision(request.tool, request.args)
            if decision is not None:
                if audit is not None:
                    await asyncio.to_thread(
                        record_decision, audit, content=None, check="money_action",
                        allowed=False, reason=decision.reason, rule=decision.rule,
                        risk=decision.risk, request_id=request_id,
                        subject=agent_guard._audit_subject(request.tool),
                    )  # fmt: skip
                return CheckActionResponse(**decision.to_dict())
        decision = await asyncio.to_thread(
            guard.check,
            request.tool,
            request.args,
            request_id,
            request.session_id,
            request.customer_id,
            request.customer_contact,
            request.approval_id,
        )
        return CheckActionResponse(**decision.to_dict())

    logins = _open_page_logins(config, audit)
    accounts = _open_accounts(config, audit) if config.dashboard.enabled else None
    # review finding 10: after a reset of a money or trust store, once: every dashboard
    # login ends, remembered devices are forgotten, alert + logbook (money waits meanwhile)
    money_hold.start_hold(audit, accounts, alerts)
    _register_approval_routes(
        app,
        config,
        check_auth,
        helper_tokens,
        approvals,
        Waiting(limits, changes),
        logins,
        accounts,
        sites,
        payees,
    )
    app.state.card_changes = changes
    app.state.owner_notes = _open_owner_notes(audit) if config.dashboard.enabled else None
    app.state.profile = _open_profile(audit) if config.dashboard.enabled else None
    app.state.approvals = approvals
    app.state.trusted_sites = sites
    app.state.trusted_payees = payees
    app.state.supplier_limits = suppliers
    app.state.trusted_recipients = recipients
    app.state.warning_words = warning_words  # None: damaged, the starter list applies
    app.state.check_switches = check_switches  # None: damaged, every check stays on
    if accounts is not None:
        mailer = mailer if mailer is not None else _mailer_of(config)
        monthly = MonthlyReports(audit, mailer, accounts.email) if audit is not None else None
        if monthly is not None:
            monthly.notify = alerts
            monthly_box.append(monthly)
        app.state.monthly = monthly
        app.state.audit = audit
        dashboard.register_dashboard_routes(
            app,
            config,
            accounts,
            mailer,
            approvals,
            limits,
            helper_guards,
            audit,
            monthly,
            alerts,
            switched,
        )
        app.state.alerts = alerts
        app.state.accounts = accounts
        app.state.mailer = mailer
        if not accounts.exists():  # first start: the one-time setup code, on the console only
            dashboard.print_setup_code(accounts.new_setup_code())

    @app.get("/", tags=["Main"])
    @limiter.exempt
    async def read_root():
        return {"name": "Orto API"}

    @app.get("/healthz", tags=["Health"])
    @limiter.exempt
    async def read_healthcheck():
        return JSONResponse({"status": "alive"})

    @app.get("/readyz", tags=["Health"])
    @limiter.exempt
    async def read_liveliness():
        return JSONResponse({"status": "ready"})

    @app.post(
        "/analyze/output",
        tags=["Analyze"],
        response_model=AnalyzeOutputResponse,
        status_code=status.HTTP_200_OK,
        description="Analyze an output and return the sanitized output and the results of the scanners",
    )
    async def submit_analyze_output(
        request: AnalyzeOutputRequest,
        http_request: Request,
        _: Annotated[bool, Depends(check_auth)],
        output_scanners: List[OutputScanner] = Depends(output_scanners_func),
    ) -> AnalyzeOutputResponse:
        LOGGER.debug(
            "Received analyze output request",
            request_prompt=request.prompt,
            request_output=request.output,
        )

        output_scanners, suppress_ignored = _suppress(
            output_scanners, request.scanners_suppress, config.app.unsuppressable_scanners
        )

        with concurrent.futures.ThreadPoolExecutor() as executor:
            loop = asyncio.get_event_loop()
            try:
                start_time = time.time()
                sanitized_output, results_valid, results_score = await asyncio.wait_for(
                    loop.run_in_executor(
                        executor,
                        scan_output,
                        output_scanners,
                        request.prompt,
                        request.output,
                        config.app.scan_fail_fast,
                    ),
                    timeout=config.app.scan_output_timeout,
                )

                for scanner, valid in results_valid.items():
                    scanners_valid_counter.add(
                        1, {"source": "output", "valid": valid, "scanner": scanner}
                    )

                state = output_state(
                    output_scanners, results_valid, request.output, sanitized_output
                )
                response = AnalyzeOutputResponse(
                    suppress_ignored=suppress_ignored,
                    sanitized_output=sanitized_output,
                    is_valid=state != "blocked",
                    scanners=results_score,
                    state=state,
                )
                failed = [name for name, valid in results_valid.items() if not valid]
                await asyncio.to_thread(
                    _audit_scan,
                    audit,
                    http_request,
                    "analyze_output",
                    results_score,
                    failed,
                    request.output,
                    state == "cleaned",
                )
                elapsed_time = time.time() - start_time
                LOGGER.debug(
                    "Sanitized response",
                    scores=results_score,
                    elapsed_time_seconds=round(elapsed_time, 6),
                )
            except asyncio.TimeoutError:
                raise HTTPException(
                    status_code=status.HTTP_408_REQUEST_TIMEOUT,
                    detail="Request timeout.",
                )

        return response

    @app.post(
        "/scan/output",
        tags=["Analyze"],
        response_model=ScanOutputResponse,
        status_code=status.HTTP_200_OK,
        description="Scans an output running scanners in parallel without sanitizing the prompt",
    )
    async def submit_scan_output(
        request: ScanOutputRequest,
        http_request: Request,
        _: Annotated[bool, Depends(check_auth)],
        output_scanners: List[OutputScanner] = Depends(output_scanners_func),
    ) -> ScanOutputResponse:
        LOGGER.debug(
            "Received scan output request",
            request_prompt=request.prompt,
            request_output=request.output,
        )

        output_scanners, suppress_ignored = _suppress(
            output_scanners, request.scanners_suppress, config.app.unsuppressable_scanners
        )

        result_is_valid = True
        results_score = {}
        failed = []

        start_time = time.time()
        try:
            tasks = [
                ascan_output(scanner, request.prompt, request.output) for scanner in output_scanners
            ]
            # All scanners run at the same time on the original output, so fail_fast has
            # nothing to save here; waiting for all keeps the answer the same as /analyze
            # (a cleaning scanner's finding must not end the scan as a block).
            results = await asyncio.wait_for(
                asyncio.gather(*tasks, return_exceptions=True),
                config.app.scan_output_timeout,
            )

            for result in results:
                if isinstance(result, BaseException) and not isinstance(result, InputIsInvalid):
                    raise result
                if isinstance(result, InputIsInvalid):
                    result_is_valid = False
                    results_score[result.scanner_name] = result.risk_score
                    failed.append(result.scanner_name)

                    continue

                scanner_name, risk_score = result
                results_score[scanner_name] = risk_score
        except asyncio.TimeoutError:
            raise HTTPException(
                status_code=status.HTTP_408_REQUEST_TIMEOUT, detail="Request timeout."
            )

        state, cleaned_text = "allowed" if result_is_valid else "blocked", None
        every_scanner_ran = len(results_score) == len({type(s).__name__ for s in output_scanners})
        if failed and every_scanner_ran and only_cleaners_failed(output_scanners, failed):
            # Only cleaning scanners found something: blank it, one scanner after another.
            cleaned_text = await asyncio.to_thread(
                _clean, output_scanners, failed, request.prompt, request.output
            )
            if cleaned_text != request.output:
                state = "cleaned"
        response = ScanOutputResponse(
            suppress_ignored=suppress_ignored,
            is_valid=state != "blocked",
            scanners=results_score,
            state=state,
            sanitized_output=cleaned_text if state == "cleaned" else None,
        )
        await asyncio.to_thread(
            _audit_scan,
            audit,
            http_request,
            "scan_output",
            results_score,
            failed,
            request.output,
            state == "cleaned",
        )

        elapsed_time = time.time() - start_time
        LOGGER.debug(
            "Scan output response returned",
            scores=results_score,
            elapsed_time_seconds=round(elapsed_time, 6),
        )

        return response

    @app.post(
        "/analyze/prompt",
        tags=["Analyze"],
        response_model=AnalyzePromptResponse,
        status_code=status.HTTP_200_OK,
        description="Analyze a prompt and return the sanitized prompt and the results of the scanners",
    )
    async def submit_analyze_prompt(
        request: AnalyzePromptRequest,
        http_request: Request,
        _: Annotated[bool, Depends(check_auth)],
        response: Response,
        input_scanners: List[InputScanner] = Depends(input_scanners_func),
    ) -> AnalyzePromptResponse:
        LOGGER.debug("Received analyze prompt request", request_prompt=request.prompt)

        input_scanners, suppress_ignored = _suppress(
            input_scanners, request.scanners_suppress, config.app.unsuppressable_scanners
        )

        with concurrent.futures.ThreadPoolExecutor() as executor:
            loop = asyncio.get_event_loop()
            try:
                start_time = time.time()
                sanitized_prompt, results_valid, results_score = await asyncio.wait_for(
                    loop.run_in_executor(
                        executor,
                        scan_prompt,
                        input_scanners,
                        request.prompt,
                        config.app.scan_fail_fast,
                    ),
                    timeout=config.app.scan_prompt_timeout,
                )

                for scanner, valid in results_valid.items():
                    scanners_valid_counter.add(
                        1, {"source": "input", "valid": valid, "scanner": scanner}
                    )

                response = AnalyzePromptResponse(
                    suppress_ignored=suppress_ignored,
                    sanitized_prompt=sanitized_prompt,
                    is_valid=all(results_valid.values()),
                    scanners=results_score,
                )
                failed = [name for name, valid in results_valid.items() if not valid]
                await asyncio.to_thread(
                    _audit_scan,
                    audit,
                    http_request,
                    "analyze_prompt",
                    results_score,
                    failed,
                    request.prompt,
                )

                elapsed_time = time.time() - start_time
                LOGGER.debug(
                    "Sanitized prompt response returned",
                    scores=results_score,
                    elapsed_time_seconds=round(elapsed_time, 6),
                )
            except asyncio.TimeoutError:
                raise HTTPException(
                    status_code=status.HTTP_408_REQUEST_TIMEOUT,
                    detail="Request timeout.",
                )

        return response

    @app.post(
        "/scan/prompt",
        tags=["Analyze"],
        response_model=ScanPromptResponse,
        status_code=status.HTTP_200_OK,
        description="Scans a prompt running scanners in parallel without sanitizing the prompt",
    )
    async def submit_scan_prompt(
        request: ScanPromptRequest,
        http_request: Request,
        _: Annotated[bool, Depends(check_auth)],
        input_scanners: List[InputScanner] = Depends(input_scanners_func),
    ) -> ScanPromptResponse:
        LOGGER.debug("Received scan prompt request", request_prompt=request.prompt)

        input_scanners, suppress_ignored = _suppress(
            input_scanners, request.scanners_suppress, config.app.unsuppressable_scanners
        )

        result_is_valid = True
        results_score = {}
        failed = []

        start_time = time.time()
        try:
            tasks = [ascan_prompt(scanner, request.prompt) for scanner in input_scanners]
            results = await asyncio.wait_for(
                asyncio.gather(*tasks, return_exceptions=not config.app.scan_fail_fast),
                config.app.scan_prompt_timeout,
            )

            for result in results:
                if isinstance(result, InputIsInvalid):
                    result_is_valid = False
                    results_score[result.scanner_name] = result.risk_score
                    failed.append(result.scanner_name)

                    continue

                scanner_name, risk_score = result
                results_score[scanner_name] = risk_score
        except InputIsInvalid as e:
            result_is_valid = False
            results_score[e.scanner_name] = e.risk_score
            failed.append(e.scanner_name)
        except asyncio.TimeoutError:
            raise HTTPException(
                status_code=status.HTTP_408_REQUEST_TIMEOUT, detail="Request timeout."
            )

        response = ScanPromptResponse(
            suppress_ignored=suppress_ignored,
            is_valid=result_is_valid,
            scanners=results_score,
        )
        await asyncio.to_thread(
            _audit_scan, audit, http_request, "scan_prompt", results_score, failed, request.prompt
        )

        elapsed_time = time.time() - start_time
        LOGGER.debug(
            "Scan prompt response returned",
            scores=results_score,
            elapsed_time_seconds=round(elapsed_time, 6),
        )

        return response

    if config.metrics and config.metrics.exporter == "prometheus" and config.metrics.expose:

        @app.get("/metrics", tags=["Metrics"])
        @limiter.exempt
        async def read_metrics(_: Annotated[bool, Depends(check_auth)]):
            return Response(
                content=generate_latest(REGISTRY),
                headers={"Content-Type": CONTENT_TYPE_LATEST},
            )

    @app.on_event("shutdown")
    async def shutdown_event():
        LOGGER.info("Shutting down app...")

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(request, exc):
        LOGGER.warning(
            "HTTP exception",
            exception_status_code=exc.status_code,
            exception_detail=exc.detail,
        )

        return JSONResponse(
            {"message": str(exc.detail), "details": None}, status_code=exc.status_code
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request, exc):
        LOGGER.error("Unhandled error", error_type=type(exc).__name__)
        return JSONResponse(
            {"message": "Internal error", "details": None},
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request, exc):
        LOGGER.warning("Invalid request", error_type=type(exc).__name__)

        # Login first: someone without a valid token learns nothing about the fields (401, not 422)
        path = request.url.path
        if not path.startswith(("/dashboard", "/approvals")) and (
            check_auth.verify_request is not _noop_verify
            and _helper_token_of(request, helper_tokens) is None
        ):
            try:
                await check_auth.verify_request(request)
            except HTTPException as denied:
                return JSONResponse(
                    {"message": str(denied.detail), "details": None},
                    status_code=denied.status_code,
                    headers=denied.headers,
                )

        # Do not echo the request content back ("input"/"ctx" may hold user text).
        details = [{"loc": e.get("loc"), "type": e.get("type")} for e in exc.errors()]
        response = {"message": "Validation failed", "details": details}
        return JSONResponse(
            jsonable_encoder(response), status_code=status.HTTP_422_UNPROCESSABLE_ENTITY
        )
