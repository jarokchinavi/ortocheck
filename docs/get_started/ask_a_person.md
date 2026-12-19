# Asks you first

Some actions should only happen after **you** say **Yes**: a big refund, closing an account.
Orto holds such an action and asks you first. Nothing happens until you say Yes or No. When
you say Yes, your AI assistant may do it **once**.

**Who does what.** **Your AI assistant** wants to do something. **Orto** checks it against
your rules. **You** say Yes or No. There are three outcomes:

- **Allowed**: your AI assistant does it on its own.
- **Waiting for you**: nothing happens until you say Yes or No. No answer in 30 minutes
  counts as No.
- **Blocked**: it does not happen. Over a hard limit, not even your Yes can allow it.

## Turn it on in the assistant rules

```text
helper: support-bot
job id: support-2026
job: Answers customer questions and gives refunds.
mode: enforce
ends on: 2027-06-30
may use search_docs
may use close_account
may refund with issue_refund
may refund without asking up to 100 EUR each, 300 EUR per day
never more than 1000 EUR per day
needs a person for: close_account
show to the person: account
```

- `needs a person for: <action>, <action>` (this is card syntax; keep it as written): in
  plain words, Orto asks you first for these actions, every time.
- **Orto asks you first for every money action**, unless it fits under `may refund without asking up to 100 EUR
  each, 300 EUR per day` (or `may pay without asking ...`; the per-day part is required). A
  money action with no such line always waits for your Yes or No. `needs a person for refunds
  over 100 EUR, 300 EUR per day` and `refunds over 100 EUR, 300 EUR per day need my OK` mean
  the same as `may refund without asking up to 100 EUR each, 300 EUR per day`; in all three
  the per-day part is required (a line without it is refused, with the line shown).
- Hard limits (`never more than 200 EUR each`, `never more than 1000 EUR per day`,
  `refunds up to ...`, `no more than ... per day`) always block, even with your Yes; an
  action that would break a hard limit anyway is BLOCKED at once, so Orto never asks you
  about something that would be blocked anyway.
- `show to the person: account, reason_code` (optional, up to 3 argument names): their
  values are shown to you on the "Waiting for you" page, but only short plain values (up to 40 letters,
  digits and `_ . , : # / + -` or a number); anything else shows as "(not shown)". Names
  that may hold message text or contact details (body, message, text, note, subject,
  email, phone, address, ...) are refused.

## What your AI assistant sees

The check comes back with `state: "waiting"` (nothing happens yet) and an `approval_id`:

```json
{"allowed": false, "state": "waiting", "rule": "waiting_for_person",
 "reason": "Waiting for a person: this action needs a person's YES first.",
 "approval_id": "ap_..."}
```

Your AI assistant tells its user that you must say Yes first. Later it asks Orto again with
**the same action, the same arguments and the same session**, plus the `approval_id`:

- you said **Yes** and it is still in time: **allowed**, once: your AI assistant does it
  (`approved_by_person`);
- you said **No**: BLOCKED (`denied_by_person`);
- you did not answer within **30 minutes**: BLOCKED (`approval_expired`; no answer counts
  as No);
- the Yes was already used, or the arguments, session, action or AI assistant differ:
  BLOCKED.

A blocked answer that carries an `approval_id` (a held link) works the same way: after your Allow once, the assistant can retry with that id.

A Yes is bound to that one action: AI assistant + session + action + the exact arguments. Base
policy blocks (secrets, deleting files, `curl | sh`, ...) never wait: they stay BLOCKED.

## How you answer

**On your dashboard (recommended):** open **Waiting for you** on your own dashboard (see
[Your dashboard](dashboard.md)), with your own login and two-step login. Once your
dashboard account exists, the `/approvals` page below no longer takes the admin token and
shows a link to the dashboard instead.

**On your phone:** open `https://<your Orto>/approvals`, log in with the admin token, and
tap **Yes, allow** or **No, block**. Every choice you make on the page asks once more:
"Are you sure? Yes, allow Refund of 150.00 EUR / Go back". Only the second tap acts;
"Go back" changes nothing. (Your AI assistant's own actions never get this step; it is
only for your choices.) The page is served by Orto itself (no outside service),
refreshes every 30 seconds and shows only the action, the helper, a short summary (for
money: the amount) and the time left; never the full arguments or customer data.
For a short alert on your phone when something waits, see [Phone alerts](phone_alerts.md).

**By API** (admin token only; helper tokens get 403):

```text
GET  /approvals/pending
POST /approvals/<approval_id>/answer   {"answer": "yes"}   or   {"answer": "no"}
```

The JSON API answer (for programs) acts at once: it has no "Are you sure?" step; the page does.

## Raising a money limit takes 24 hours

When you change the assistant rules so that a money limit gets **looser** (a higher amount, a new
or higher "without asking" amount, or a hard limit removed), Orto keeps the **old** limit
for 24 hours. The page shows it under **Pending limit changes** ("refunds without asking,
each: 50.00 EUR to 150.00 EUR, active in 23 hours") with a **Cancel this raise** button
(it asks "Are you sure?" too). After 24 hours Orto puts the new limit in force; you do not need to do anything. A cancelled
raise stays cancelled; to try again, write a different amount on the card. Making a limit
**stricter** applies at once. Changing the currency counts as a raise (meanwhile money in
the new currency waits or is blocked).

By API (admin token only): `GET /limits/pending` and
`POST /limits/pending/<raise_id>/cancel`.

Changing a tool's kind (`may refund with` to `may pay with` or `may use`) counts as a raise
too: the old limits keep applying to it for 24 hours. The limits belong to the helper, not
the job id; a new helper id starts from its own card (logbook: `limit_new_helper`).

Orto remembers the limits in force in `orto_money_limits.db` next to the logbook (key
file readable only by you; each helper's whole state is covered by one keyed check with a
version number, so a deleted, changed or older copied-back row is caught). A card with
money lines refuses to start without such a place. If the file is damaged or
changed by hand, Orto refuses to start (or blocks money actions) instead of guessing;
to reset on purpose, see "Starting a store fresh" below. Finished limit changes
(active, cancelled or replaced) are removed after 1 year; the limits in force and
pending raises are never removed.
The logbook gets `limit_raise_pending`, `limit_raise_active` and `limit_raise_cancelled`.

## Old rules files

An old rules file with `mode: trial` still works and acts exactly like `mode: enforce`:
an action that needs a person really waits for your Yes. Logbook rows from before Dec 7
may still read "Would wait for a person in trial mode: ..." (rule `would_wait`); they stay
readable.

## Good to know

- Every step is in the [logbook](logbook.md): `waiting_for_person`, `approved_by_person`,
  `denied_by_person`, `approval_expired`.
- Waiting actions are kept in `orto_approvals.db` next to the logbook (keyed hashes only,
  never the arguments; the key file is readable only by you). A restart forgets nothing.
  Orto never resets this file by itself (see "Starting a store fresh" below).
- The answer time can be changed in the API config: `approvals: {minutes: 30}`. Behind a
  proxy that ends https, set `approvals: {secure_cookie: true}`.
- The page login lasts 12 hours. After 5 wrong logins from one address, that address must
  wait (1, 2, 4, ... seconds, up to 15 minutes); wrong logins from elsewhere never lock
  you out.
- Page logins, the wait after wrong logins and the "Are you sure?" steps are kept in
  `orto_page_logins.db` next to the logbook, so **a restart does not log you out** and
  does not reset the wait. Only keyed hashes are stored (never the login cookie, the
  confirm tokens or the addresses themselves); an "Are you sure?" step still works only
  once and only for 5 minutes. Without a logbook they live in memory (Orto warns).
- **Changing the admin token logs everyone out.** The logins store keeps a keyed
  fingerprint of the admin token (never the token). If the token is different at the next
  start (for example because the old one leaked), every page login and open "Are you
  sure?" step is wiped, a warning is logged and the logbook gets `logins_wiped`. You can
  also log everyone out on purpose: stop Orto and run
  `python -m orto reset-store logins --yes-i-am-sure`.
- A Yes works once. Using it is also written to the logbook (`approval_used`), and Orto
  checks the logbook before it lets a Yes through, so putting back an older copy of the
  approvals file cannot make a used Yes work again.
- The page only accepts its own forms: a request from another website is refused, and the
  page gets no cross-site (CORS) access.
- A card where Orto asks you first only works with the admin token turned on: in no-login mode
  Orto refuses to start.
- At most 100 actions of one helper (1000 in all) can wait at once; more are BLOCKED.

## When Orto cannot be reached

The small Python client `orto/client.py` (standard library only) never lets an action
through by accident: on a time-out (2 seconds), a network error, a server error, "too many
requests" or an odd answer, the action is **blocked**: your AI assistant does not do it
(state `unavailable`, wait and try again). The time-out covers the whole answer. While Orto
is down, your AI assistant may only do tools on your own `low_risk_tools` list (default:
none), and never a money action. The client only
believes a complete, plain JSON answer from Orto (no repeated names, `state` present). It
talks straight to Orto, not through the proxy settings of your environment (turn those on
with `use_env_proxy=True`), and warns when the address is plain `http://` to another machine.

```python
from orto.client import OrtoClient

client = OrtoClient("https://orto.example.internal", token=HELPER_TOKEN, helper_id="support-bot",
                    low_risk_tools=["search_docs"])
d = client.check_action("close_account", {"account": "acc-1"}, session_id="chat-77")
if d.allowed:
    ...  # run it
elif d.state == "waiting":
    ...  # later: client.check_action(..., approval_id=d.approval_id)
```

## Starting a store fresh

Orto keeps its memory in small files next to the logbook ("stores"): `approvals`
(`orto_approvals.db`), `limits` (`orto_money_limits.db`), `money`
(`orto_money_totals.db`, money totals per day, kept 90 days), `sessions`
(`orto_customer_sessions.db`) and `logins` (`orto_page_logins.db`). Each has a key file
next to it (`<file>.key`).

Orto **never starts a store fresh by itself**. It refuses to start, with a message that
says which store and why, when:

- the file or its key file is missing while the other is there, or they do not belong
  together, or the store's seal is missing;
- **both** files are gone, but the logbook says the store existed before (also when
  anyone deleted the logbook's list of stores: the anchor file shows that);
- the store comes from **another Orto install** (another logbook), or a **different**
  store file was put in its place;
- an **older copy** of the store was put back (every store counts its changes, and the
  logbook remembers the highest count it has seen);
- the store was reset on purpose and its **old files were put back**.

To start one fresh on purpose, stop Orto and run:

```bash
python -m orto reset-store approvals --yes-i-am-sure
```

(Use the store's name from the list above; `--audit <logbook file>` if the logbook is not
`./orto_audit.db`; `--dir <folder>` if the stores are elsewhere.) Without `--yes-i-am-sure`
it only shows what would be removed. Everything in that store is lost. The reset is
written to the logbook first (`store_reset`); the next start makes a new, empty store and
writes `store_created`. The very first start, when nothing exists yet, just works (and
writes `store_created`). Without a logbook nothing remembers the stores, so deleting both
files starts fresh; add `--no-logbook` to the command in that case.

`reset-store` only removes real stores: it refuses the logbook's own files
(`orto_audit.db`, its `.key` and `.anchor`) and any file that the logbook does not know and
that does not carry a store's seal. A money totals file from before stores had a key file
needs no reset: the next start upgrades it in place and keeps today's totals.

What this cannot catch: if anyone deletes **everything** (the logbook with its key and
anchor, and all stores), the next start looks like a first start. Keep a copy of the
logbook's head somewhere else (`python -m orto.audit verify` prints it) and check it later
with `--expect-head`.
