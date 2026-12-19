"""Ready-made assistant rules for "Add assistant" on the dashboard (D6b-1).

Three starting points in plain words: support, sales, bookings. The person may edit the
text, but only to make it NARROWER than the ready-made card: fewer actions, lower money
amounts, an earlier end date, more "needs a person" lines, another name and job text. It
always starts with "mode: enforce" (an old "mode: trial" card still loads and works the
same). The edited text is read
by the normal assistant rules parser (JobCard.parse): nothing is guessed.

A new card is saved as a file (0600, never over an existing file or through a link) in the
folder `orto_new_cards` next to the logbook. It is switched on from the dashboard
(orto.job_card.switch_on: PIN + code, 24 hours, Orto makes its helper token), or by the
person who runs the server (add the file to `job_cards` in the config, give it a helper
token, restart).
"""

from __future__ import annotations

import os
import stat
from datetime import date, timedelta
from typing import Any

from .card import MAX_CARD_BYTES, JobCard, JobCardError

FOLDER = "orto_new_cards"
RULE_DAYS = 90

TEMPLATES: dict[str, dict[str, str]] = {
    "support": {
        "title": "Customer support",
        "plain": (
            "Answers customer questions, looks up a customer's ticket and sends short replies. "
            "Small refunds (up to 20 EUR each, 50 EUR a day) go ahead by themselves; larger "
            "ones wait for your Yes; never more than 200 EUR each. A reply goes only to the "
            "customer it talks with (and your own addresses); any other address waits for "
            "your Yes. Once it has read a customer's ticket, it replies only to that "
            "customer. These rules apply from the first day."
        ),
        "text": """\
helper: support-assistant
job id: support-desk
job: Answers customer questions, looks up their ticket and sends short replies.
mode: enforce
ends on: {ends}
may use search_help_pages which sends nothing out
may use read_ticket
may use send_reply
reads customer data with: read_ticket
replies only to the customer with: send_reply
may refund with issue_refund
may use issue_refund which sends nothing out
may refund without asking up to 20 EUR each, 50 EUR per day
never more than 200 EUR each
only my links
only my payees
replies only to the customer
""",
    },
    "sales": {
        "title": "Sales questions",
        "plain": (
            "Answers questions about your products and prices and books a call with your "
            "sales team. Booking a call waits for your Yes. It moves no money. A reply goes "
            "only to the customer it talks with (and your own addresses); any other address "
            "waits for your Yes. These rules apply from the first day."
        ),
        "text": """\
helper: sales-assistant
job id: sales-desk
job: Answers questions about products and prices and books a call with the sales team.
mode: enforce
ends on: {ends}
may use search_products
may use send_reply
may use book_sales_call
needs a person for: book_sales_call
only my links
replies only to the customer
""",
    },
    "bookings": {
        "title": "Bookings",
        "plain": (
            "Shows free times, makes, moves and cancels a customer's appointments and sends "
            "a short confirmation. Cancelling waits for your Yes. It moves no money. A reply "
            "goes only to the customer it talks with (and your own addresses); any other "
            "address waits for your Yes. Once it has looked up a customer's booking, it "
            "replies only to that customer. These rules "
            "apply from the first day."
        ),
        "text": """\
helper: bookings-assistant
job id: bookings-desk
job: Shows free times and makes, moves and cancels appointments for customers.
mode: enforce
ends on: {ends}
may use check_free_times which sends nothing out
may use find_booking
may use make_booking which sends nothing out
may use move_booking which sends nothing out
may use cancel_booking which sends nothing out
may use send_reply
reads customer data with: find_booking
replies only to the customer with: send_reply
needs a person for: cancel_booking
only my links
replies only to the customer
""",
    },
}


def template_text(name: str, today: date | None = None) -> str:
    ends = (today or date.today()) + timedelta(days=RULE_DAYS)
    return TEMPLATES[name]["text"].format(ends=ends.isoformat())


def template_card(name: str, today: date | None = None) -> JobCard:
    return JobCard.parse(template_text(name, today), source=f"ready-made rules '{name}'")


def widening_lines(
    card: JobCard, base: JobCard, check_mode: bool = True, any_reply: bool = False
) -> list[str]:
    """Every way `card` allows more than `base`, in plain words (empty: only narrower).
    check_mode=False skips the "keep mode: enforce" line (trial and enforce apply the same
    rules; used by the switch-on check of a card edited on the server). any_reply=True: the
    person chose "replies may go to any address" in "Add assistant" (review finding 7; the
    switch-on still shows it as looser, and it then needs the PIN + code + 24 hours)."""
    problems: list[str] = []
    if base.only_customer and not card.only_customer and not any_reply:
        problems.append(
            "Keep the line 'replies only to the customer' (or choose 'Replies may go to any "
            "address' below the rules)."
        )
    if check_mode and card.mode not in ("enforce", "trial"):
        problems.append("Keep the line 'mode: enforce'.")
    if card.ends_on > base.ends_on:
        problems.append(f"The end date can be at most {base.ends_on.isoformat()}.")
    for tool, kind in card.tools.items():
        if tool not in base.tools:
            problems.append(
                f"'{tool}' is not in the ready-made rules. Here you can only remove actions; "
                "new actions are added in the rules file on the server."
            )
        elif kind != base.tools[tool]:
            problems.append(f"'{tool}' must stay as it is in the ready-made rules.")
    widen = [
        ("may send email to", card.email_domains, base.email_domains),
        ("may open website", card.websites, base.websites),
        ("internal domain", card.internal_domains, base.internal_domains),
        ("internal address", card.internal_addresses, base.internal_addresses),
        ("internal number", card.internal_numbers, base.internal_numbers),
        ("show to the person", card.show_args, base.show_args),
        ("which sends nothing out", card.no_send, base.no_send),
        ("which moves no money", card.no_money, base.no_money),
        ("replies only to the customer with", card.reply_tools, base.reply_tools),
    ]
    for label, mine, theirs in widen:
        extra = sorted(set(mine) - set(theirs))
        if extra:
            problems.append(
                f"'{label}' lines can only be removed here, not added ({', '.join(extra)}). "
                "Add them in the rules file on the server."
            )
    for tool in base.customer_reads:
        if tool in card.tools and tool not in card.customer_reads:
            problems.append(  # noqa: PERF401
                f"'{tool}' reads customer data: keep it in the 'reads customer data' line."
            )
    for tool in base.needs_person:
        if tool in card.tools and tool not in card.needs_person:
            problems.append(  # noqa: PERF401
                f"'{tool}' waits for a person in the ready-made rules: keep it that way."
            )
    for tool in base.text_tools:
        if tool in card.tools and tool not in card.text_tools:
            problems.append(  # noqa: PERF401
                f"'{tool}' sends text messages: keep it in the 'sends text messages' line."
            )
    if base.only_my_links and not card.only_my_links:
        problems.append("Keep the line 'only my links' (links only to your own trusted websites).")
    if base.only_my_payees and not card.only_my_payees and card.moves_money:
        problems.append(
            "Keep the line 'only my payees' (payments, and refunds that name a bank account, "
            "go only to your own trusted payees)."
        )
    if card.money and base.currency and card.currency != base.currency:
        problems.append(
            f"Keep the currency {base.currency} (change it in the rules file on the server)."
        )
    for name, cents in card.money.items():
        if name not in base.money and name.startswith("free_"):
            # a new "without asking" line is fine when it only lowers an amount the
            # ready-made card already lets go without asking (same scope: each / per day)
            scope = name.split(":")[0]
            same = [v for n, v in base.money.items() if n.split(":")[0] == scope]
            if name == "free_day:all" and same and cents <= max(same):
                continue
            problems.append(
                "Money may only go out without asking up to the ready-made rules' amounts."
            )
        elif name in base.money and cents > base.money[name]:
            problems.append("Money amounts can only be lowered here, not raised.")
    for name in base.money:
        if name.startswith("hard_") and name not in card.money and card.moves_money:
            problems.append("Keep the 'never more than' lines (you can lower the amounts).")  # noqa: PERF401
    return list(dict.fromkeys(problems))


def closest_widening(card: JobCard, today: date | None = None) -> tuple[str, list[str]]:
    """For a card edited on the server before it is switched on: ("", []) when it is only
    narrower than one of the ready-made cards (mode ignored), else (title of the closest
    ready-made card, every line where it allows more)."""
    best: tuple[str, list[str]] | None = None
    for key in TEMPLATES:
        problems = widening_lines(card, template_card(key, today), check_mode=False)
        if not problems:
            return "", []
        if best is None or len(problems) < len(best[1]):
            best = (TEMPLATES[key]["title"], problems)
    assert best is not None
    return best


def check(
    name: str, text: str, taken: Any = (), today: date | None = None, any_reply: bool = False
) -> JobCard:
    """Parse the edited text with the normal parser and check it is only narrower than the
    ready-made card `name` (any_reply: the person chose that replies may go to any
    address). Raises JobCardError with a plain reason."""
    if name not in TEMPLATES:
        raise JobCardError("Choose one of the ready-made rule sets.")
    card = JobCard.parse(text, source="your rules")
    problems = widening_lines(card, template_card(name, today), any_reply=any_reply)
    if problems:
        raise JobCardError(problems[0])
    for clash in card.money_contradictions():
        raise JobCardError(f"Two money lines say different things: {clash}. Lower the first.")
    if card.helper_id.startswith(".") or card.helper_id in taken:
        raise JobCardError(
            f"An assistant called '{card.helper_id}' already exists; choose another name."
        )
    return card


# The two choices in "Add assistant" and in an assistant's settings (review findings 7, 11)
REPLY_LINE = "replies only to the customer"
REFUND_LINE = "every refund waits for my Yes"
_SETTING_LINES = {"replies only to the customer", "every refund waits for my yes"}


def with_settings(text: str, only_customer: bool, refunds_wait: bool) -> str:
    """The card text with the two settings set: "replies only to the customer" (on/off)
    and "every refund waits for my Yes" (on/off; only on a card that refunds). Other lines
    stay exactly as they are."""
    lines = [
        line
        for line in text.splitlines()
        if " ".join(line.split()).rstrip(".").lower() not in _SETTING_LINES
    ]
    while lines and not lines[-1].strip():
        lines.pop()
    if only_customer:
        lines.append(REPLY_LINE)
    if refunds_wait:
        lines.append(REFUND_LINE)
    return "\n".join(lines) + "\n"


def rewrite(folder: str, name: str, text: str) -> None:
    """Replace the text of the saved card `name` (a new file put in its place in one step,
    0600, never through a link). Raises JobCardError with a plain reason."""
    read_card(folder, name)  # it must exist and be a plain file
    if len(text.encode("utf-8")) > MAX_CARD_BYTES:
        raise JobCardError("The card is too long.")
    path = os.path.join(folder, name + ".card")
    tmp = os.path.join(folder, f".{name}.{os.getpid()}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(tmp, flags, 0o600)
    except OSError:
        raise JobCardError(f"The rules file for '{name}' cannot be written.") from None
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text if text.endswith("\n") else text + "\n")
        os.replace(tmp, path)
    except OSError:
        if os.path.lexists(tmp):
            os.remove(tmp)
        raise JobCardError(f"The rules file for '{name}' cannot be written.") from None


def save(folder: str, card: JobCard, text: str) -> str:
    """Write the card file (0600, new file only, never through a link). Returns its path.
    Raises JobCardError if a card with that name was saved before."""
    if os.path.islink(folder):
        raise JobCardError("The folder for new cards is a link; Orto does not write there.")
    try:
        os.mkdir(folder, 0o700)
    except FileExistsError:
        pass
    if not os.path.isdir(folder) or os.path.islink(folder):
        raise JobCardError("The folder for new cards cannot be used.")
    path = os.path.join(folder, card.helper_id + ".card")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        raise JobCardError(
            f"A card for '{card.helper_id}' was saved before; choose another name."
        ) from None
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text if text.endswith("\n") else text + "\n")
    return path


def saved_cards(folder: str) -> list[str]:
    """Names of the cards saved in the folder (newest last)."""
    try:
        names = [n for n in os.listdir(folder) if n.endswith(".card")]
    except OSError:
        return []
    return sorted(n[:-5] for n in names)


def read_card(folder: str, name: str) -> str:
    """The text of the saved card `name` (never through a link, at most MAX_CARD_BYTES).
    Raises JobCardError with a plain reason."""
    if (
        type(name) is not str
        or not name
        or name.startswith(".")
        or "/" in name
        or "\\" in name
        or os.path.islink(folder)
    ):
        raise JobCardError("There is no such new card.")
    path = os.path.join(folder, name + ".card")
    try:
        fd = os.open(
            path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        )
    except OSError:
        raise JobCardError(f"The rules file for '{name}' cannot be read.") from None
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise JobCardError(f"The rules file for '{name}' cannot be read.")
    with os.fdopen(fd, "rb") as f:
        raw = f.read(MAX_CARD_BYTES + 1)
    if len(raw) > MAX_CARD_BYTES:
        raise JobCardError(f"The rules file for '{name}' is too long.")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise JobCardError(f"The rules file for '{name}' is not plain text (UTF-8).") from None
