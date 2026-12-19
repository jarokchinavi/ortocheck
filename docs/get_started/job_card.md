# Assistant rules

Assistant rules keep one AI helper (support, sales, bookings) to the job you hired it for.
It is a small text file in plain words: what the helper is for, what it may do, who it may
email, which websites it may open, how much money it may move, and until when.

Orto checks every action **twice**: first against your base policy
([agent protection](agent_protection.md)), then against the helper's assistant rules. Both must
say yes. Assistant rules can only make things stricter, never looser.

## Example 1: a support helper

```text
# Our support helper
helper: support-bot
job id: support-2026
job: Answers customer questions about orders and gives small refunds.
mode: enforce
ends on: 2027-06-30

may use search_docs
may use send_email
may send email to example.com
may use fetch_page
may open website help.example.com

may refund with issue_refund
may refund without asking up to 50 EUR each, 200 EUR per day
refunds up to 100 EUR
no more than 500 EUR per day
```

## Example 2: a booking helper

```text
# Our booking helper
helper: booking-bot
job id: bookings-winter
job: Books tables, answers questions about opening hours and takes deposits.
mode: enforce
ends on: 2027-03-31

may use check_calendar
may use book_table
may use send_email
may send email to example.com

may pay with take_deposit
payments over 50 EUR, 200 EUR per day need my OK
over 300 EUR per day need my OK
```

## The lines Orto understands

Write one sentence per line. Lines starting with `#` are notes for you.

| line | meaning |
| --- | --- |
| `helper: <name>` | the helper's name (letters, digits, `_ . -`) |
| `job id: <name>` | a name for this job, e.g. `support-2026` |
| `job: <your words>` | what the helper is for (for people; Orto does not read it) |
| `mode: enforce` | the rules apply for real (an old `mode: trial` works the same) |
| `ends on: 2027-06-30` | after this day (UTC) every action is blocked |
| `may use <action>` | the helper may use this action (it must also be in the base policy) |
| `may send email to example.com` | allowed email domain (`*.example.com` = also sub-domains) |
| `may open website help.example.com` | allowed website (also for links inside arguments) |
| `may use <action> which moves no money` | for an action whose name sounds like money but never moves any |
| `may pay with <action>` / `may refund with <action>` | this action moves money |
| `may refund without asking up to 50 EUR each, 200 EUR per day` / `may pay without asking ...` | up to how much your AI assistant may move **on its own, without asking you**; above it, Orto asks you first (the per-day part is required: a line without it is refused, with the line shown); anything above it, or any money with no such line, waits for your yes |
| `never more than 200 EUR each` / `never more than 500 EUR per day` | hard limits for all money actions: more is always BLOCKED, even after your yes |
| `payments up to 50 EUR` / `refunds up to 100 EUR` | a **hard** limit for one payment / refund: more is always BLOCKED, even after your yes (it does not mean "up to 50 EUR alone") |
| `payments over 50 EUR, 200 EUR per day need my OK` / `refunds over ... need my OK` | same as `may pay without asking up to 50 EUR each, 200 EUR per day`: above it, Orto asks you first (see [asks you first person](ask_a_person.md)); the per-day part is required |
| `needs a person for refunds over 100 EUR, 300 EUR per day` / `... payments over ...` | the same as `refunds over 100 EUR, 300 EUR per day need my OK`: your AI assistant may refund **on its own** up to 100 EUR each and 300 EUR a day; above that it waits for your yes (money waits for you by default, so this line lets the small amounts go alone; per-day part required) |
| `every refund waits for my Yes` | no refund goes alone, whatever the amount (also within the "without asking" amounts); the hard limits still block on top; needs a refund action. The dashboard choice "Small refunds" sets this line |
| `no more than 500 EUR per day` | hard limit for all money of the day (same as `never more than 500 EUR per day`); more is BLOCKED |
| `over 500 EUR per day need my OK` | same: above it, Orto asks you first |
| `needs a person for: close_account` | card syntax for: Orto asks you first for this action, every time; nothing happens until you say Yes or No ([asks you first](ask_a_person.md)) |
| `show to the person: account` | up to 3 arguments whose short values you see on the "Waiting for you" page |
| `reads customer data with: get_order, get_customer` | these actions read customer data (see [customer data](customer_data.md)) |
| `internal domain: example.com` | your own company's domain: customer data may go there |
| `internal address: owner.shop@gmail.com` | one exact address (or a comma list) that counts as internal, for shared mail like Gmail; the helper may email exactly this address without a `may send email to gmail.com` line (the base policy must allow the domain) |
| `may use <action> which sends nothing out` | in a session with customer data, this action never sends anything out |
| `replies only to the customer with: send_reply` | in a session with customer data, a reply goes only to that customer's own email address or phone number (see [Customer data](customer_data.md)) |
| `sends text messages with: send_sms, send_whatsapp` | these actions send text messages (SMS, WhatsApp); in a session with customer data they may only go to that customer's own number or an internal number |
| `internal number: +31 20 555 0100` | one exact phone number (or a comma list) that counts as internal; write it with `+` and the country code |
| `replies only to the customer` | a reply, email or text message (an action on a `replies only to the customer with:` or `sends text messages with:` line, an email action, or one whose name says it sends: send, reply, email, sms, message, ...) goes only to the customer of this conversation (the `customer_contact` your own system sends with the check, or the one customer whose data this session read) and to your internal domains, addresses and numbers; any other address or number (under `to`, `cc`, `email`, `phone`, `address`, ..., or an email address anywhere outside the message text) **waits for your Yes** (PIN, dashboard only). An exact address on the dashboard's **Trusted recipients** list counts like an internal address (24 hours after adding it); a message with a card number, bank account number (IBAN), ID number or warning word still waits. On in the three ready-made sets |
| `only my payees` | a payment to a bank account or payee that is not on your trusted payee list waits for your Yes, whatever the amount (see [Only my payees](#only-my-payees)); needs a money action on the card |

**Anything else is refused.** Orto never guesses what a line means. When it does not
understand a line, it stops at start-up and shows the line:

```text
support.card line 12: Orto does not understand this line, so nothing was guessed:
"may give discounts when nice"
```

Write names and domains with plain letters A-Z only: look-alike letters from other alphabets
are refused (only the `job:` line may use any letters). Names are stored in lowercase, so
`Support-Bot` and `support-bot` are the same helper. Quotes in a shown line appear as `\"`.

**Money is found by what an action carries, not by its name.** Any call whose arguments
hold an amount and a currency is a money action, whatever the action is called: an
amount-like name with a number or a number written as text (`12.50`, `"1,250.00"`,
`"12.50 EUR"`, `"€12"`), together with a currency, also deeper inside the arguments.

- Amount-like names: `amount`, `amt`, `price`, `total`, `cost`, `balance`, `payment`,
  `refund`, `charge`, ... **anywhere** in the name (`amount_due`, `unit_amount_decimal`,
  `price_eur`); the short words `sum`, `fee` and `value` as a whole word (`service_fee`),
  or anywhere in the name when a currency is given too. Names are compared after turning
  look-alike letters (for example a Cyrillic "а") into plain ones; a name that is still
  not plain letters and holds a number counts as money.
- A currency: any value under a currency-like name (`currency`, `currency_code`, `unit`,
  `cur`, `ccy`, ...), also a list or an object; a currency code in the amount's own name
  (`price_eur`); or a currency in the amount text (`"300 euros"`).
- Amounts are also found in a list (`[300]`), in other digits (`"３００"`), written as
  `3e2`, and inside text that holds JSON.
- **On a card with money rules, an amount without a currency counts as money too.**

Orto asks you first for such a call, and every hard limit applies (its amount must be
clear, see below); anything unclear is BLOCKED. On a card with no money rules at all, such
a call is BLOCKED. An action marked
`may use <action> which moves no money` that is called with an amount and a currency is
BLOCKED too. This can catch a harmless number now and then (for example `fee_id: 7` on a
card with money rules): Orto then asks you first, which is the safe side.

As an extra safety net, an action whose **name** sounds like money (it contains pay,
refund, transfer, charge, invoice, wire, withdraw, money, credit, debit, purchase, order,
deposit, ...) is a money action even without an amount, unless it is written as
`may use <action> which moves no money`. Even then, if it is called with an amount-like
argument (`amount`, `total`, `price`, `currency`, ...), it is BLOCKED.

Other things it refuses: a missing `helper`, `job id`, `job`, `mode` or `ends on` line, a
line given twice, a date that does not exist, a currency not in capitals (`eur`), two
currencies on one card, and an action, email domain or website that the base policy does
not allow ("assistant rules can only narrow the base policy"). A money action without any limit
is accepted: every one of its actions then waits for a person's Yes.

## What happens to an action

- **Not on the card**: BLOCKED, "not part of this assistant's job". Also an email to a domain,
  or a link to a website, that is not on the card.
- **After the end date**: BLOCKED.
- **Money**: the action must have an `amount` (like `12.50` or `"12.50 EUR"`) and a
  `currency` (`EUR`). Unclear amounts are BLOCKED: commas (`12,50`), more than 2 decimals,
  zero or less, a missing or different currency, a second amount-like argument (`total`,
  `price`, `value`, ...), or any other number in the arguments (give ids as text, e.g.
  `"order": "A-17"`): which number is the real amount? Orto does not convert currencies. The `amount` of a money action is checked
  as an amount only, so `127.10` is not mistaken for an internet address; all other
  arguments are still checked for internal addresses.
- **Money waits by default**: every money action (one with a `may pay with` /
  `may refund with` line, or any action whose name sounds like money, e.g. pay, refund,
  transfer, reimburse, settle, rebate, remit, cash(back), payout, voucher, compensate,
  credit_account, top_up) **waits for your
  Yes or No** (state `waiting`, rule `waiting_for_person`, with an `approval_id`; see
  [asks you first](ask_a_person.md)), unless it fits under the card's `without asking`
  amounts. `need my OK` lines still work: `refunds over 100 EUR, 300 EUR per day need my OK`
  means the same as `may refund without asking up to 100 EUR each, 300 EUR per day`. Every
  line that lets money move without asking needs its per-day amount, or the card is refused
  (with the line shown). An action that waits is not counted
  toward the day until your Yes is used.
- **Over a hard limit** (`... up to`, `never more than`, `no more than ... per day`):
  BLOCKED at once, also after your Yes (Orto never asks you about something that would be
  blocked anyway).
- **Raising a money limit takes 24 hours**: when you change the card so that a limit gets
  looser (a higher amount, a new or higher `without asking` amount, or a hard limit
  removed), the old limit stays for 24 hours, and the change shows as "pending" on the
  "Waiting for you" page (see [asks you first](ask_a_person.md)). You can cancel it there (or by API) until then. A
  cancelled raise stays cancelled for that value, also after the yearly history cleanup.
  Making a limit stricter applies at once. Changing the currency counts as a raise, and so
  does changing a tool's kind (`may refund with` to `may pay with` or `may use`): the old
  limits keep applying to that tool for 24 hours. While any hard limit is in force (also
  one you just removed), it applies to **every** money action of the helper, in that
  limit's currency: another currency or an unclear amount is BLOCKED, also after a yes.
  The limits belong to the **helper**: a new `job id` does not start over. A new `helper`
  id is a new helper: it starts from its own card (Orto writes `limit_new_helper` to the
  logbook).
- **Every looser change to the card waits 24 hours** (Owner, Dec 7): Orto remembers each
  helper's card as last applied (its parsed lines, in the sealed file
  `orto_card_changes.db` next to the logbook) and compares a newly loaded card line by
  line. Stricter lines work at once. Looser lines keep the old rule for 24 hours: adding an
  action, an email domain, a website, an internal domain, address or number, a "which sends
  nothing out" line or `needs a person for unsure links`; removing `only my links`, `only my
  payees`, `needs a person for:`, `replies only to the customer`, `every refund waits for
  my Yes` or a `reads customer data` action; a later `ends on`; any change to `sends text
  messages with:` or `replies only to the customer with:`. You get an
  alert, it is in the logbook, and it shows on "Waiting for you" (cancel there, with the
  admin API `/limits/pending`, or on `/approvals`); a password reset pushes it back to 24
  hours from the reset. A cancelled change stays cancelled for that value. Money amounts,
  `which moves no money` and action kinds follow the money rule above. `mode`, `job`, `job
  id` and `show to the person` apply at once (the rules are real). A helper id Orto
  has never seen starts from its card, but a helper that disappears while a new one appears
  in the same card file or with the same helper token is a **rename**: the new name keeps the
  old rules and money limits, the rename and every looser line wait 24 hours (cancelling
  the rename cancels them). The first start after this update takes each current card as
  applied. A record changed outside Orto is refused (the helper does not start).
- **A place to remember the limits**: a card with any money line needs the logbook (or
  `limit_store=<file>`); without one Orto refuses to start, because after a restart a
  raised limit would apply at once. (`LimitStore(None, memory_only=True)` is for tests
  only.)
- **Day totals** are counted when Orto says yes, per helper and per day (UTC), in a small
  file `orto_money_totals.db` next to the logbook (with its key file, like the other
  stores; Orto never starts it fresh by itself). Two payments at the same moment can never
  both slip under the limit. Day totals older than 90 days are removed.

## Only my payees

With the line `only my payees` (on in the ready-made "Customer support" card), Orto checks
**who** gets the money, not only how much. For every money action it looks for the payee in
the arguments: every IBAN in any text (any case, with spaces, dashes, dots, slashes or
invisible characters), else an account number or a payee id (`account_number`,
`payee: {account: ...}`, `supplier_id`, ...), and a supplier name if one is given. Every
IBAN found must be trusted; half an IBAN, an IBAN split over two arguments, or a value
under `recipient` / `destination` / `beneficiary` / `bank_details` that is not the trusted
payee (one of its accounts or its supplier name) makes the payment wait.

- **Payee on your trusted list**: the normal money rules decide, as before. Tip: add a
  payee with its supplier name too. A payee added by bank account only makes payments wait
  when they also name a recipient.
- **Payee not on the list**: the payment **waits for your Yes**, also when it is small
  (state `waiting`). "Waiting for you" shows the masked account (`NL** **** **** 1234`) and
  the supplier name, with "Yes, allow" (your PIN), "No, block" and "Always trust this payee"
  (PIN + authenticator code, trusted after 24 hours, cancellable; that payment still needs
  its own Yes or No).
- **A known supplier with a new bank account** counts as unknown: it waits, with the reason
  "new bank account for this supplier". Check with the supplier by phone first.
- **No payee found** in a payment: it waits.
- **An IBAN with wrong check digits**: BLOCKED.
- **Money limits stay on top**: a trusted payee still obeys every limit; `never more than`
  still blocks.
- **Refunds**: a refund with no bank account in its arguments goes back to the customer's
  own payment, so it works as before. A refund with a bank account anywhere in its
  arguments (also in a note), or with any other destination, is checked like a payment.
- **Other destinations**: a value under a name that says where money goes (an email,
  `paypal`, a `wallet`, a `sort_code`, `routing`, `swift`/`bic`, a `card`, an `address`,
  `pay_to`, ...) or any other plain value inside a payee object must belong to the trusted
  payee too. Otherwise the payment waits, also when a trusted payee id is given as well.

The list is on the dashboard page **Payees** (the admin API under `/payees` can read it,
remove a payee and cancel a waiting one, but never add or trust one: "Do this on your
dashboard"). Adding a payee asks for your PIN and a code from your authenticator app and
starts after 24 hours;
you can cancel until then. Removing one works at once. A password reset makes every waiting
payee wait 24 hours again. Orto keeps each account only as a keyed hash plus an encrypted
masked label (sealed store `orto_trusted_payees.db`, key file 0600, checked like the other
stores; a changed or copied-back file is refused and payments wait or are blocked).

## Old rules files

An old rules file with `mode: trial` still loads and applies exactly the same rules as
`mode: enforce`: every block is a real block and every wait really waits for a person,
including hard money limits, a bad IBAN, "only my payees", "only my links", dangerous links,
customer data and "needs a person for:". It is not marked in any way. The base policy
blocks as always.

Logbook rows written before Dec 7, when trial mode only showed what it would block, keep
their old reason `Would block in trial mode: ...` (rule `would_block:...` or `would_wait`)
and are still shown as "Would block (trial)".

Every logbook record of a helper carries its `helper_id` and `job_id`.

## Using it

In Python:

```python
from orto.agent_guard import AgentGuard
from orto.job_card import JobCard

card = JobCard.load("support.card")          # shows the line if something is wrong
guard = AgentGuard("policy.yml", audit={"path": "orto_audit.db"}, job_card=card)
guard.check("issue_refund", {"order": "A-1001", "amount": "20.00", "currency": "EUR"})
```

Through the API, list the card files in the config file and give **each helper its own
token**, naming the one helper id it may act for:

```yaml
job_cards:
  - ./cards/support.card
  - ./cards/booking.card
helper_tokens:
  - token: ${SUPPORT_HELPER_TOKEN:}
    helpers: [support-bot]
  - token: ${BOOKING_HELPER_TOKEN:}
    helpers: [booking-bot]
```

Each helper token works only for `POST /check/action` and only with its own helper ids
(another helper id gives `403`). The main `auth` token is the admin token: it reads
`/audit` and uses the scan endpoints, but it may not act for a helper (`403`). Orto refuses to
start when assistant rules have no helper tokens, when a token names a helper without a card, when
a token names more than one helper (the assistant could then pick the looser card), or when
two tokens are the same.

```bash
curl -X POST http://localhost:8000/check/action \
  -H "Authorization: Bearer $SUPPORT_HELPER_TOKEN" -H "Content-Type: application/json" \
  -d '{"helper_id": "support-bot", "tool": "send_email", "args": {"to": "ann@example.com", "body": "hi"}}'
# {"allowed": false, "reason": "Blocked: not part of this assistant's job.", "rule": "not_on_job_card", ...}
```

When assistant rules are configured, a missing or unknown `helper_id` is BLOCKED ("there are no
assistant rules for this assistant"), with any token. Without assistant rules, the base policy applies, but
an action that moves money is always BLOCKED there (`money_no_job_card`): money only moves for
an assistant with its own assistant rules, token and limits, never with the admin key alone.

## Known limits

- Only the argument named `amount` (with `currency`) is read as the amount; the tool that
  pays must use exactly that amount. An amount under another name (`price`, `total`, ...)
  or deeper in the arguments makes the action a money action, but its amount counts as
  unclear: BLOCKED while money limits are in force, otherwise Orto asks you first, and
  you see "amount unclear".
- A day total counts what Orto allowed, not what was really paid.
- A daily limit needs the logbook (or `money_store=<file>` in Python) to keep the totals.
