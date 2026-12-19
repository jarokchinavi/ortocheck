# Customer data stays inside

When an AI helper reads data about a customer (an order, an address, a complaint), that data
may only go back to **that same customer**, or to your own company's addresses. Orto checks
this before every action, so a tricked helper cannot email one customer's order to someone
else or post it to an outside website.

## Turn it on in the assistant rules

Add these lines to the helper's [assistant rules](job_card.md):

```text
# Support helper that reads customer data
helper: support-bot
job id: support-2026
job: Answers customer questions about their orders.
mode: enforce
ends on: 2027-06-30
may use get_order which moves no money
may use get_customer
may use send_email
may send email to *.example.com
may send email to example.com
may use read_file which sends nothing out
reads customer data with: get_order, get_customer
internal domain: example.com
```

- `reads customer data with:` names the actions that read customer data.
- `internal domain:` is your own company (sub-domains count too). There can be several.
  Public and shared domains are refused (for example `co.uk`, `github.io`, `gmail.com`).
- `internal address: owner.shop@gmail.com` (one address, or several with commas) counts
  exactly that address as internal, never the whole domain. Use `internal domain` for your
  own company domain; use `internal address` for single addresses on shared mail like
  Gmail. You do not need a `may send email to gmail.com` line for it (that would open all
  of Gmail): the exact address is enough, as long as the base policy allows its domain.
- `may use <action> which sends nothing out` marks an action that never sends data anywhere.
- `sends text messages with: send_sms, send_whatsapp` marks text-message actions, and
  `internal number: +31 20 555 0100` (or a comma list) is one of your own numbers.
- `replies only to the customer with: send_reply` marks reply actions: in a session with
  customer data a reply may only go to that customer's own email address or phone number
  (or an internal address or number). The ready-made Support and Bookings sets use it.

## What your program sends with each check

Every action check of this helper needs a **session id**. Use **one stable session id per
conversation** and never reuse it for another conversation. A check without one is BLOCKED. A reading action also needs the **customer id**, and, if you have
it, the customer's own email address or phone number from **your own records** (never from
the AI's words):

```python
guard.check("get_order", {"order_id": "A-1001"},
            session_id="chat-77", customer_id="cust-42", customer_contact="ann@mail.example")
guard.check("send_email", {"to": "ann@mail.example", "body": "..."}, session_id="chat-77")
```

Over the API, `POST /check/action` takes the same fields: `session_id`, `customer_id`,
`customer_contact` (plain letters, digits and `_ . : @ -`; at most 128 characters; the
contact must be a plain email address or a full phone number). Wrong values are refused
with status 422.

A phone number must have `+` and the country code, like `+31 6 1234 5678`; single
spaces, dashes or dots and one `(0)` are fine. `00` instead of `+` only works without
spaces (`0031612345678`). Orto keeps it as `+31612345678`, and only as
a keyed hash. A number without a country code (`0612345678`) is refused. Write numbers
with `+`: the base policy reads number groups like `0031` or `0177.0.0.1` as possible
internet addresses and blocks them.

## What happens

After a reading action, the session "holds" that customer's data. From then on Orto
**denies by default**: only these actions are allowed in that session.

- **Reading actions** named on the card.
- **Email**: every address in the action (recipients, and any address in the text) must be
  that customer's own address, on an internal domain, or an internal address.
- **Websites (http)**: every URL must be on an internal domain. Only the URL may name a
  host: another argument holding a host (a `proxy`, `callback`, `redirect`, ... or any value
  that is just a host name) must be internal too.
- **Text messages** (actions on the `sends text messages with:` line): every number must
  be that customer's own number or an internal number. Under names that say where it goes
  (`to`, `cc`, `bcc`, `recipients`, `number`, `phone`, `mobile`, `group`, `channel`,
  `contact`, `chat_id`, `list`, `audience`, ...) only those numbers are allowed. Every other
  value (outside `body`, `text`, `message`, `content`, `msg`, `caption`) must be one of
  those numbers or a short plain word like `sms`. A link, an address, a local number or any
  other text there is BLOCKED.
- **Replies** (actions on the `replies only to the customer with:` line): under names that
  say where it goes (`to`, `email`, `phone`, `address`, `recipient`, `url`, `webhook`, ...)
  only that customer's own email address or phone number, an internal address or an
  internal number; at least one is needed. Plain text under `text`, `body`, `message`,
  `subject`, ... is the reply itself. Every other value must be a short plain id or word
  (like `T-1001`); a link, an address or a long number there is BLOCKED.
- **Actions marked `which sends nothing out`** on the card.

Everything else (files, shell, tickets, chat, any other action, whatever its name) is
BLOCKED: "customer data may only go back to that customer".
- **Two customers in one session**: only internal addresses are left.
- **No contact given** for the customer: only internal addresses and numbers.
- **One contact per customer**: an email address or a phone number. With an email contact,
  texts may only go to internal numbers; with a phone contact, emails only to internal
  addresses. A different contact for the same customer in one session is BLOCKED.

The normal email and website rules of the base policy and the card still apply as well.

The [logbook](logbook.md) stores `data_origin` as a keyed hash of the customer id (for
example `customer #3f9a0c12ab45`), never the id or the address itself.

## Limits

- Sessions are kept in a small file next to the logbook (`orto_customer_sessions.db`, or
  `session_store=<file>`), so a restart forgets nothing. It holds only keyed hashes of
  session ids, customer ids and contacts; the key is in `<file>.key` (both readable only by
  you). Without a logbook or file, sessions live in memory and Orto warns at start that a
  restart forgets them.
- Orto **never resets the store by itself**. If the file is missing, empty, damaged or
  replaced, or the key file is missing, changed or readable by others, Orto refuses to start
  and says why. To reset on purpose, stop Orto and run
  `python -m orto reset-store sessions --yes-i-am-sure` (written to the logbook); see
  [Asks you first](ask_a_person.md#starting-a-store-fresh).
- A session is forgotten after 24 hours without use; it then leaves a small mark for 30
  days, so if the same session id comes back it may only send to internal addresses (it
  never starts fresh). A session id Orto has **never seen** starts fresh, so keep one stable
  id per conversation. At most 10,000 sessions with customer data are kept; when full, a new
  session cannot read customer data until old ones time out (nothing is dropped early).
- Orto only sees the action's arguments, not the data the reading action returned.

## Replies: allowed, but cleaned

The output check `PrivateData` blanks payment card numbers, bank account numbers (IBANs
that pass the check-digit test), secrets (keys, tokens,
passwords, private keys) and the email addresses and phone numbers of **other people** in a
reply. Addresses and numbers the user wrote in their own question stay, and so do addresses
on `keep_domains` (your company). It uses no AI model and no network.

The other checks always look at the **original** reply, never at the cleaned one, so
cleaning cannot hide anything from them. Hidden forms are found too
(full-width or other digits, invisible characters, odd separators); the blanked text is
the original's.

When only such private data was found, the reply is **not blocked whole**: the answer has
`state: "cleaned"`, `is_valid: true` and the cleaned text in `sanitized_output` (on both
`/analyze/output` and `/scan/output`). Always show `sanitized_output`. A reply with any other
finding is still `state: "blocked"`. The logbook
records a cleaned reply as allowed, with the reason starting `allowed_cleaned`.
`Sensitive` with `redact: true` (the default config) counts as a cleaning check too.

A request's `scanners_suppress` cannot switch off the checks listed in config
`app.unsuppressable_scanners`: they run anyway, and the answer lists them in
`suppress_ignored`.
