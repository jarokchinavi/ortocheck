"""Small client for AI helpers: ask Orto before every action. Standard library only, and this
file imports nothing else from Orto, so it can be copied into a helper's code as is.

    client = OrtoClient("https://orto.example.internal", token=HELPER_TOKEN, helper_id="support-bot")
    d = client.check_action("send_email", {"to": "ann@example.com", "body": "..."}, session_id="s1")
    if d.allowed:
        ...run the action...
    elif d.state == "waiting":
        ...tell the user a person must say yes; later ask again with approval_id=d.approval_id...

Safe when something breaks: on a timeout (default 2 s), a network error, a server error
(5xx), "too many requests" (429) or an answer that is not what Orto sends, the action is
NOT allowed (state "unavailable", with `retry_after` seconds as advice). Only tools on your
own `low_risk_tools` list (default: none) may go ahead while Orto cannot be reached, and
never a tool whose name sounds like money. Any other refusal (401, 403, 422, ...) is a setup
problem: not allowed, state "refused". This client never says "allowed" by accident: only
an exact, well-formed "allowed" answer from Orto allows an action.
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
import warnings
from dataclasses import dataclass
from typing import Any, Iterable
from urllib.parse import urlsplit

DEFAULT_TIMEOUT = 2.0
DEFAULT_RETRY_AFTER = 5
MAX_ANSWER_BYTES = 64_000
# Same words as orto.job_card.card.MONEY_TOOL_WORDS (kept here so this file stands alone).
MONEY_TOOL_WORDS = (
    "pay", "refund", "transfer", "charge", "invoice", "wire", "withdraw", "money",
    "credit", "debit", "purchase", "order", "deposit", "reimburs", "settle", "rebate",
    "remit", "cash", "payout", "voucher", "compensat", "creditaccount", "topup",
)  # fmt: skip
_STATES = ("allowed", "blocked", "waiting")
_LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")


class _Duplicate(ValueError):
    pass


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """json object hook: a name given twice is unclear (which one counts?)."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _Duplicate(key)
        result[key] = value
    return result


def looks_like_money(tool: str) -> bool:
    norm = re.sub(r"[^a-z0-9]", "", str(tool).lower())
    return any(word in norm for word in MONEY_TOOL_WORDS)


@dataclass(frozen=True)
class ClientDecision:
    allowed: bool
    state: str  # allowed | blocked | waiting | unavailable | refused
    reason: str
    rule: str = ""
    approval_id: str | None = None
    retry_after: int | None = None  # seconds to wait before asking again (when unavailable)


def _limit_wait(response: Any, seconds: float) -> None:
    """Best effort: one read may wait at most the time left (else the deadline check after
    the read still says 'unavailable')."""
    sock = getattr(getattr(getattr(response, "fp", None), "raw", None), "_sock", None)
    if sock is not None:
        try:
            sock.settimeout(max(seconds, 0.001))
        except OSError:
            pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect could send the token elsewhere: never follow one."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


class OrtoClient:
    def __init__(
        self,
        base_url: str,
        token: str,
        helper_id: str | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        low_risk_tools: Iterable[str] = (),
        use_env_proxy: bool = False,
    ) -> None:
        """low_risk_tools: tools that may go ahead while Orto cannot be reached (default
        none). A tool whose name sounds like money is refused here.
        timeout: the most time one whole check may take (connect + full answer).
        use_env_proxy: also use the HTTP(S)_PROXY settings of the environment (default off:
        the token only ever goes straight to base_url)."""
        if not re.fullmatch(r"https?://[^\s/?#]+(/[^\s?#]*)?", base_url or ""):
            raise ValueError("base_url must be http(s)://host[:port][/path]")
        if not token:
            raise ValueError("token is required")
        if not 0 < float(timeout) <= 60:
            raise ValueError("timeout must be between 0 and 60 seconds")
        low_risk = frozenset(low_risk_tools)
        money = sorted(t for t in low_risk if looks_like_money(t))
        if money:
            raise ValueError(f"low_risk_tools: money actions can never go ahead offline: {money}")
        self.url = base_url.rstrip("/") + "/check/action"
        self.token = token
        self.helper_id = helper_id
        self.timeout = float(timeout)
        self.low_risk_tools = low_risk
        handlers: list[Any] = [_NoRedirect]
        if not use_env_proxy:
            handlers.append(urllib.request.ProxyHandler({}))
        self._opener = urllib.request.build_opener(*handlers)
        host = (urlsplit(base_url).hostname or "").lower()
        if base_url.startswith("http://") and host not in _LOCAL_HOSTS:
            warnings.warn(
                "OrtoClient: base_url uses plain http to another machine; the helper token "
                "and the arguments travel unencrypted. Use https.",
                stacklevel=2,
            )

    def check_action(
        self,
        tool: str,
        args: dict[str, Any] | None = None,
        session_id: str | None = None,
        customer_id: str | None = None,
        customer_contact: str | None = None,
        approval_id: str | None = None,
    ) -> ClientDecision:
        """Ask Orto. Never raises; anything unclear is not allowed."""
        try:
            extra = {
                "helper_id": self.helper_id,
                "session_id": session_id,
                "customer_id": customer_id,
                "customer_contact": customer_contact,
                "approval_id": approval_id,
            }
            body: dict[str, Any] = {"tool": tool, "args": args if args is not None else {}}
            body.update({k: v for k, v in extra.items() if v is not None})
            data = json.dumps(body, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError):
            return ClientDecision(False, "refused", "The action's arguments are not plain JSON.")
        try:
            return self._ask(tool, data)
        except Exception:  # anything at all: fail closed
            return self._unavailable(tool, None)

    def _ask(self, tool: str, data: bytes) -> ClientDecision:
        request = urllib.request.Request(
            self.url,
            data=data,
            method="POST",
            headers={
                "Authorization": "Bearer " + self.token,
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
        )
        deadline = time.monotonic() + self.timeout
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                if response.status != 200:
                    return self._refused(response.status)
                kind = (response.headers.get("Content-Type") or "").split(";")[0]
                if kind.strip().lower() != "application/json":
                    return self._unavailable(tool, None)
                raw = b""
                while len(raw) <= MAX_ANSWER_BYTES:  # read in pieces, keep to the deadline
                    left = deadline - time.monotonic()
                    if left <= 0:
                        return self._unavailable(tool, None)
                    _limit_wait(response, left)
                    piece = response.read1(4096)
                    if not piece:
                        break
                    raw += piece
                if time.monotonic() > deadline:
                    return self._unavailable(tool, None)
        except urllib.error.HTTPError as err:
            code = err.code
            retry = err.headers.get("Retry-After") if err.headers else None
            err.close()
            if code == 429 or code >= 500:
                return self._unavailable(tool, retry)
            return self._refused(code)
        except (urllib.error.URLError, OSError, ValueError):  # network error or timeout
            return self._unavailable(tool, None)
        return self._read(tool, raw)

    def _read(self, tool: str, raw: bytes) -> ClientDecision:
        if len(raw) > MAX_ANSWER_BYTES:
            return self._unavailable(tool, None)
        try:
            answer = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicates)
        except (UnicodeDecodeError, ValueError):  # also a name given twice
            return self._unavailable(tool, None)
        if type(answer) is not dict:
            return self._unavailable(tool, None)
        allowed, reason, rule = answer.get("allowed"), answer.get("reason"), answer.get("rule")
        state = answer.get("state")  # required: an answer without it is not Orto's
        approval_id = answer.get("approval_id")
        if (
            type(allowed) is not bool
            or type(reason) is not str
            or type(rule) is not str
            or state not in _STATES
            or (state == "allowed") != allowed
            or (approval_id is not None and type(approval_id) is not str)
            or (state == "waiting" and not approval_id)
        ):
            return self._unavailable(tool, None)
        return ClientDecision(
            allowed, state, reason, rule, approval_id if state in ("waiting", "blocked") else None
        )

    def _unavailable(self, tool: str, retry: Any) -> ClientDecision:
        try:
            seconds = min(max(int(retry), 1), 3600) if retry is not None else DEFAULT_RETRY_AFTER
        except (TypeError, ValueError):
            seconds = DEFAULT_RETRY_AFTER
        if type(tool) is str and tool in self.low_risk_tools and not looks_like_money(tool):
            return ClientDecision(
                True,
                "allowed",
                "Orto could not be reached; this tool is on your low-risk list, so it may go ahead.",
                "orto_unavailable_low_risk",
                retry_after=seconds,
            )
        return ClientDecision(
            False,
            "unavailable",
            "Orto could not be reached or gave an unclear answer, so the action is not allowed. "
            "Wait and try again.",
            "orto_unavailable",
            retry_after=seconds,
        )

    @staticmethod
    def _refused(code: int) -> ClientDecision:
        return ClientDecision(
            False,
            "refused",
            f"Orto refused the request (HTTP {int(code)}); check the token and helper_id.",
            "orto_refused",
        )
