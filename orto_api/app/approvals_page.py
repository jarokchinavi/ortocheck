"""The /approvals page: a small, phone-friendly page served by Orto itself where a person
answers YES or NO to actions that wait for them. Plain server-rendered HTML, no JavaScript,
no outside service (no fonts, scripts or images from elsewhere). Every shown value is
escaped. Login with the admin token sets an HttpOnly, SameSite=Strict session cookie
(Secure over https); every YES/NO form carries a CSRF token bound to that session.
Logins and confirm steps are kept in a file (orto.job_card.page_logins), so a restart
neither logs anyone out nor resets the wait after wrong logins.
"""

from __future__ import annotations

from html import escape

from orto.job_card.rules import readable_summary

from .dashboard import (
    PALETTE_DARK,
    PALETTE_LIGHT,
    _hours_left,
    _plural,
    parse_form as _parse_form,
)

from orto.job_card.page_logins import (  # noqa: F401  (names used by the app and checks)
    CONFIRM_SECONDS,
    FREE_TRIES,
    MAX_TRACKED,
    SESSION_SECONDS,
    PageLoginStore,
)

COOKIE = "orto_approvals"
MAX_FORM_BYTES = 4096

HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
        "frame-ancestors 'none'; base-uri 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",  # no-referrer makes Chrome send Origin: null on our own form posts (refused)
    "Cache-Control": "no-store",
}

# Logins, CSRF tokens, the wait after wrong logins and the "Are you sure?" tokens are kept
# in orto.job_card.page_logins (SQLite next to the logbook: a restart forgets nothing).


def parse_form(body: bytes) -> dict[str, str] | None:
    """A small url-encoded form: one value per name, blank ones left out. None if too big or odd."""
    return _parse_form(body, max_fields=10, max_bytes=MAX_FORM_BYTES, keep_blank=False)


_STYLE = (
    f":root{{{PALETTE_DARK}}}\n"
    f"@media (prefers-color-scheme:light){{:root{{{PALETTE_LIGHT}}}}}\n"
) + """*{box-sizing:border-box}
body{margin:0;color:var(--text);
background:radial-gradient(900px 520px at 78% -8%,var(--glow1),transparent 70%),
radial-gradient(760px 480px at 6% 4%,var(--glow2),transparent 70%) fixed,var(--bg);
font:15px/1.55 Inter,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;overflow-wrap:anywhere}
a{color:var(--text)}
header{position:sticky;top:0;z-index:5;padding:12px 16px;
padding-top:calc(12px + env(safe-area-inset-top,0px));border-bottom:1px solid var(--line);
background:var(--glass);backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px);
display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
.brand{display:inline-flex;align-items:center;min-height:32px;color:var(--text);text-decoration:none}
.brand svg{display:block}.brand .t{stroke:var(--teal)}.brand .tf{fill:var(--teal)}
.brand .beta{font-size:.68rem;font-weight:600;letter-spacing:.04em;margin-left:6px;padding:1px 6px;border-radius:6px;border:1px solid var(--teal);color:var(--teal);text-transform:uppercase}
.top{display:flex;gap:14px;align-items:center;flex-wrap:wrap;justify-content:flex-end}
.top form{margin:0}
.top a,.top button.link{display:inline-flex;align-items:center;min-height:44px;color:var(--muted)}
main{max-width:640px;margin:0 auto;padding:16px}
h1,h2{font-family:"Space Grotesk",Inter,system-ui,sans-serif;letter-spacing:-.02em}
h1{font-size:28px;line-height:1.15;margin:8px 0 6px}
h2{font-size:19px;margin:22px 0 8px}
.muted{color:var(--muted);font-size:14px}
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:16px;
margin:12px 0;box-shadow:inset 0 1px 0 var(--inset)}
.state{font-weight:700;font-size:20px;color:var(--amber)}
.row{display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap}
dl{margin:10px 0;display:grid;grid-template-columns:auto 1fr;gap:4px 12px}
dt{color:var(--muted)}dd{margin:0;word-break:break-word}
.buttons{display:flex;gap:10px;margin-top:12px;flex-wrap:wrap}
.buttons form{flex:1;min-width:140px}
button,.button{width:100%;min-height:48px;border-radius:12px;border:1px solid var(--line);
font:inherit;font-weight:700;cursor:pointer;background:transparent;color:var(--text);
display:inline-flex;align-items:center;justify-content:center;text-decoration:none;padding:0 14px}
button.yes,.button.main{background:var(--grad);color:var(--on-teal);border-color:transparent}
button.no{border-color:var(--red);color:var(--red)}
input{width:100%;min-height:48px;border-radius:12px;border:1px solid var(--line);
background:var(--bg);color:var(--text);font:inherit;padding:0 12px;margin:6px 0 12px}
.msg{border:1px solid var(--line);border-left:3px solid var(--amber);border-radius:12px;
background:var(--card);padding:8px 12px;margin:12px 0}
.msg.ok{border-left-color:var(--green)}.msg.bad{border-left-color:var(--red)}
.link{background:none;border:0;color:var(--muted);width:auto;min-height:44px;font-weight:400;
text-decoration:underline}
"""


def _page(body: str, refresh: bool = False) -> str:
    meta = '<meta http-equiv="refresh" content="30">' if refresh else ""
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>Waiting for you - Orto</title>{meta}<style>{_STYLE}</style></head><body>"
        f"{body}</body></html>"
    )


def _brand() -> str:
    from .dashboard import BRAND_SVG  # one logo for both pages

    return f'<a class="brand" href="/dashboard/" aria-label="Orto beta">{BRAND_SVG}<span class="beta">beta</span></a>'


def _message(message: tuple[str, str] | None) -> str:
    if not message:
        return ""
    kind, text = message
    return f'<p class="msg {escape(kind)}" role="status">{escape(text)}</p>'


def render_login(message: tuple[str, str] | None = None, basic: bool = False) -> str:
    fields = (
        '<label for="u">User name</label><input id="u" name="username" autocomplete="username">'
        '<label for="p">Password</label>'
        '<input id="p" name="password" type="password" autocomplete="current-password">'
        if basic
        else '<label for="t">Admin token</label>'
        '<input id="t" name="token" type="password" autocomplete="current-password">'
    )
    return _page(
        f'<header>{_brand()}</header><main>'
        "<h1>Waiting for you</h1>"
        '<p class="muted">Log in with the admin token to answer the actions that wait for '
        "your Yes or No.</p>"
        f"{_message(message)}"
        f'<form class="card" method="post" action="/approvals/login">{fields}'
        '<button class="yes" type="submit">Log in</button></form></main>'
    )


def render_moved() -> str:
    return _page(
        f'<header>{_brand()}</header><main>'
        "<h1>This page moved</h1>"
        "<p>Answer waiting actions on your dashboard, with your own login: "
        '<a href="/dashboard/waiting">open the dashboard</a>.</p></main>'
    )


def _time_left(seconds: int) -> str:
    if seconds < 60:
        return "less than a minute left"
    minutes = seconds // 60
    return f"{_plural(minutes, 'minute')} left"


def render_list(
    items: list[dict],
    csrf: str,
    message: tuple[str, str] | None = None,
    raises: list[dict] | None = None,
) -> str:
    token = escape(csrf, quote=True)
    cards = []
    for item in items:
        aid = escape(str(item["approval_id"]), quote=True)
        hidden = (
            f'<input type="hidden" name="csrf" value="{token}">'
            f'<input type="hidden" name="approval_id" value="{aid}">'
        )
        cards.append(
            '<section class="card"><div class="row"><span class="state">Waiting for you</span>'
            f'<span class="muted">{escape(_time_left(int(item["seconds_left"])))}</span></div>'
            f"<dl><dt>What</dt><dd>{escape(readable_summary(str(item['summary'])))}</dd>"
            f"<dt>Action</dt><dd>{escape(str(item['tool']))}</dd>"
            f"<dt>AI assistant</dt><dd>{escape(str(item['helper_id']))}</dd></dl>"
            + (
                '<p class="muted">Approve this on your dashboard (PIN): it is a payment to a '
                "payee not on your trusted list, or it holds a link. No: it is blocked.</p>"
                '<div class="buttons">'
                if item.get("dashboard_only")
                else '<p class="muted">Yes: your AI assistant does this action once. No: it is '
                "blocked.</p>"
                '<div class="buttons">'
                f'<form method="post" action="/approvals/answer">{hidden}'
                '<input type="hidden" name="answer" value="yes">'
                '<button class="yes" type="submit">Yes, allow</button></form>'
            )
            + f'<form method="post" action="/approvals/answer">{hidden}'
            '<input type="hidden" name="answer" value="no">'
            '<button class="no" type="submit">No, block</button></form>'
            "</div></section>"
        )
    if not cards:
        cards.append('<section class="card"><p>Nothing is waiting for you.</p></section>')
    limit_cards = []
    for item in raises or []:
        rid = escape(str(item["raise_id"]), quote=True)
        limit_cards.append(
            '<section class="card"><div class="row"><span class="state">Raise pending</span>'
            f'<span class="muted">{escape(_hours_left(int(item["seconds_left"])))}</span>'
            f"</div><dl><dt>Limit</dt><dd>{escape(str(item['what']))}</dd>"
            f"<dt>From</dt><dd>{escape(str(item['old']))}</dd>"
            f"<dt>To</dt><dd>{escape(str(item['new']))}</dd>"
            f"<dt>AI assistant</dt><dd>{escape(str(item['helper_id']))}</dd></dl>"
            '<form method="post" action="/approvals/limits/cancel">'
            f'<input type="hidden" name="csrf" value="{token}">'
            f'<input type="hidden" name="raise_id" value="{rid}">'
            '<button class="no" type="submit">Cancel this raise</button></form></section>'
        )
    limits_html = ""
    if limit_cards:
        limits_html = (
            "<h2>Pending limit changes</h2>"
            '<p class="muted">A raised money limit waits 24 hours; until then the old limit '
            "stays. Cancel it if you did not mean it.</p>" + "".join(limit_cards)
        )
    count = len(items)
    title = f"{count} waiting for you" if count else "Waiting for you"
    return _page(
        f"<header>{_brand()}"
        '<div class="top"><a href="/dashboard/">Changes map</a>'
        '<form method="post" action="/approvals/logout">'
        f'<input type="hidden" name="csrf" value="{token}">'
        '<button class="link" type="submit">Log out</button></form></div></header><main>'
        f"<h1>{escape(title)}</h1>"
        '<p class="muted">Your AI assistant wants to do these actions. Nothing happens until '
        "you say Yes or No. No answer before the time runs out counts as No. This page "
        "refreshes every 30 seconds.</p>"
        '<p><a class="button main" href="/dashboard/#waiting">Open the Changes map: '
        "waiting items now live there</a></p>"
        f"{_message(message)}{''.join(cards)}{limits_html}</main>",
        refresh=True,
    )


# ---- "Are you sure?": every choice a person makes on this page goes through this ----------


def render_confirm(question: str, button: str, kind: str, confirm: str, csrf: str) -> str:
    """The second page: "Are you sure?" with one button that acts and "Go back"."""
    css = "yes" if kind == "yes" else "no"
    return _page(
        f'<header>{_brand()}</header><main>'
        "<h1>Are you sure?</h1>"
        f'<section class="card"><p>{escape(question)}</p>'
        '<div class="buttons"><form method="post" action="/approvals/confirm">'
        f'<input type="hidden" name="csrf" value="{escape(csrf, quote=True)}">'
        f'<input type="hidden" name="confirm" value="{escape(confirm, quote=True)}">'
        f'<button class="{css}" type="submit">{escape(button)}</button></form>'
        '<form method="get" action="/approvals"><button type="submit">Go back</button></form>'
        "</div></section></main>"
    )
