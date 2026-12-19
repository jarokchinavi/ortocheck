# Changelog

Orto starts from version 0.3.16 of the original MIT-licensed project (see CREDITS.md).
The format is based on [Keep a Changelog](https://keepachangelog.com/en/2.0.0/).

## [Unreleased]

### Changed

- Desktop 0.3.23: new "Start over" button in the Orto window: after two warnings (the logbook is deleted for good) Orto closes, and the next start deletes everything in the data folder before any file is opened, then offers a new account. Backups are never touched.
- Desktop 0.3.22: "Remember this device" can be ticked before a PIN exists; the code page then asks for a new 6-digit PIN and remembers the device in the same step. PIN boxes take at most 6 numbers (number keypad on phones). Clicking plain text no longer shows a typing cursor; labels and buttons cannot be selected by a click.
- Desktop 0.3.21: opening Orto goes to the home page, which decides (still logged in: home; remembered device: the PIN only; else the login), instead of always showing the password page; the backup reminder, the new-version question and the restore question close with the window's X and with Esc (Windows greyed out the X of a Yes/No box).
- Desktop 0.3.20: "Forgot password" without email in two steps (prove it is you with your account email and an authenticator or backup code, then choose a new password); "Remember this device" works in the desktop app; the Reports pages no longer show a command line to desktop users.
- Desktop 0.3.19: smoother scrolling (calm static sky and solid cards on phones and tablets, no rebuild when the address bar slides; the app's page background no longer repaints on every scroll); one shared reader for the stores' saved state; guides say "key" where the buttons do.
- Desktop 0.3.18: "Trial" is gone (new assistants apply their rules from day one; old trial files still work); a small "Beta" tag next to the logo; "Forgot password" works in the desktop app without email (email plus authenticator or backup code, on this computer only); easy-read wording across the app; bug notes open the mail program addressed to the Orto team (the address is never shown); update notice; Windows icon cache refresh after install.
- Desktop 0.3.17: Orto's key files are locked with a lock key kept in the Windows or Mac password store (a copied data folder alone no longer holds readable keys; the backup file still moves Orto to a new PC). App icon (the Orto logo with its name). Update notice: the Orto window tells when a new version is ready and never installs anything by itself.
- Phone menu: closing no longer makes the page jump (no body scroll lock); it fades in and out smoothly (respects reduced motion).
- Dashboard: the phone menu panel now hangs directly from the sticky top bar (anchored, not a fixed 68 px offset), so it never slides under the bar with a banner, safe-area inset or scrolled page; the page cannot scroll under the open menu.
- Dashboard: phone menu always fits a short screen (scrolls inside, 44 px rows, Settings/Theme/Log out inside it); "Waiting for you" is now the first branch of the Changes map (the amber badge links to it) and is gone from the menu; the Changes map home is a pure mindmap. The /dashboard/waiting page still works.

- Dashboard: on phones the menu is now a top bar (hamburger, logo, waiting count) that drops a frosted panel (CSS only, no script). The Changes map is the home page (waiting items with Yes/No first, then the rules map, collapsed); the separate Overview page is gone.
- Dashboard on a phone: the bottom tab bar is gone; a menu button in the header opens a frosted side menu from the left (all pages, waiting count, Settings, Theme, Log out), plus an amber waiting badge in the header. No script. Desktop is unchanged.
- Dashboard UX round 2: waiting items first on the Overview and a count on the "Waiting for you" tab; plain card titles ("Refund 90.00 EUR"), "no answer = No", same-size buttons, sorted by time left; Overview shows only blocked/waiting rows; Logbook hides System rows ("Show system notes"); tables become stacked cards on a phone; Money limits page: short help, "Saved" and the waiting raise together at the top.

### Security
- Rules review (Dec 7), the Owner's answers to the open points. Replies (finding 7): new
  card line `replies only to the customer` (on in all three ready-made sets, a choice in
  "Add assistant" and on the assistant's new **Settings** page): a reply, email or text
  message goes only to the conversation's customer (`customer_contact`, or the one
  customer whose data the session read) and to internal domains, addresses and numbers;
  any other address or number waits for a Yes (PIN, dashboard only; the admin key gets
  "Approve this on your dashboard"). Turning it off is looser: PIN + code, then the card
  file change waits 24 hours (alert, cancellable). After a store reset (finding 10): once
  a money or trust store (`limits`, `money`, `payees`, `sites`, `card_changes`) was reset,
  every money action waits for a Yes until the owner saves that assistant's money limits
  again (PIN + code; rule `money_limits_checked`); at the next start every dashboard login
  ends and remembered devices are forgotten (rule `money_hold_started`, alert); every
  dashboard page shows "Check and save your money limits". Read from the logbook (kept
  store records), so it survives restarts. Small refunds (finding 11): card line `every
  refund waits for my Yes`, a choice in "Add assistant" and in Settings; back to automatic
  is looser (PIN + code + 24 hours). Lowering money limits (finding 18): a save that
  raises nothing asks only the PIN + "Are you sure?" (no PIN: the password, no code);
  raising is unchanged; a lowering that became a raise meanwhile is refused. Help texts
  (finding 13): the job card help and docs say plainly that `payments up to` is a hard
  block and that `needs a person for refunds over ...` lets the AI refund alone up to the
  amount. Admin key (finding 5c, changed by the Owner, Dec 7): `POST /payees/trusted`,
  `/payees/held/{id}/trust`, `/links/trusted`, `/links/blocked/remove` and
  `/links/held/{id}/trust` (trust a website, take one off the blocked list, trust a payee)
  may be started with the admin key only together with the dashboard owner's password
  (`owner_password`); the 24 hours and the cancel stay, and removing, blocking and cancelling
  still work. Held approvals (payee, link, reply to another address) stay dashboard-only.
- Rules review (Dec 7), part B (findings 2 and 6). Every looser change to an assistant's
  rules file waits 24 hours, sends an alert and can be cancelled; stricter changes work at
  once. Orto keeps each assistant's card as last applied (parsed lines) in the sealed store
  `orto_card_changes.db` and compares every loaded card with it (config `job_cards` at
  start; dashboard assistants whenever their file changes). Looser: a new action, email
  domain, website, internal domain/address/number or "sends nothing out" line; removing
  "only my links", "only my payees", "needs a person for:" or a customer-data read; a later
  end date; any change to the reply/text-message lines. A helper renamed in the files (same
  card file or token) keeps the old rules and money limits; the rename waits 24 hours too.
  Waiting changes show on "Waiting for you", `/limits/pending` and `/approvals`; a password
  reset pushes them back. A history of every change (per part: old -> new, stricter/looser,
  status, time) is kept for the coming Changes map. A dashboard assistant's card can now be
  edited in place (same token, no 24-hour downtime for a stricter edit).
- Rules review (Dec 7), part A. Trial mode now applies the real rules, exactly as
  `mode: enforce` (Owner decision): every block blocks and every wait waits; decisions are
  only marked "Trial: " (reason, logbook) and a small "Trial" tag on the dashboard. Old
  "would block" logbook rows stay readable. The admin key: a money action with no job card
  is blocked (`money_no_job_card`); a payment held by "only my payees" or an action held by
  "only my links" cannot be approved with the admin key (API and old `/approvals` page:
  "Approve this on your dashboard (PIN)"). The ready-made Support and Bookings sets work
  after reading customer data (new card line `replies only to the customer with:`; internal
  actions marked "which sends nothing out"). "Only my payees": other destination fields
  (email, PayPal, wallet, sort code, card, address, ...) make a payment or refund wait.
  Switch-on shows every line where a hand-edited card is looser than its ready-made set.
  Also: one helper per token, shared hosting names cannot be trusted, contradicting money
  lines are named, a stricter day total is accepted in the editor, a damaged store no longer
  stops a password reset from holding the others, and doc fixes.
- Only my payees: a job card line `only my payees` (on in the ready-made "Customer support"
  card) makes a payment to a bank account (IBAN, account number) or payee id not on the
  trusted payee list wait for Yes + PIN, whatever the amount, showing the masked account
  (`NL** **** **** 1234`) and supplier name. A known supplier with a new bank account counts
  as unknown ("new bank account for this supplier"); a payment with no payee waits; an IBAN
  with wrong check digits is blocked. Money limits still apply on top. Refunds that name no
  account keep working as before. New dashboard page "Payees" (add = PIN + code, active after
  24 hours, cancellable; remove at once) and "Always trust this payee" on a waiting payment;
  admin API routes under `/payees`; sealed store `orto_trusted_payees.db` (keyed hashes and
  encrypted masked labels, never the plain account). A password reset pushes waiting payees
  back 24 hours. IBANs are found in every text argument (any case, separators, invisible
  characters); half or split IBANs make a payment wait. The base guard no longer reads the
  digit groups of a valid IBAN (`NL91 ABNA 0417 1643 00`) as an internal address.
- Phone login: a 6-digit PIN (Settings > PIN, password + code to set; easy PINs refused) and
  "Remember this device" (up to 30 days from the full login; PIN unlock; 5 wrong PINs in
  total forget the device; PIN/password change, reset and log out everywhere forget all
  devices; only a keyed hash of the cookie is stored, Secure + HttpOnly + SameSite=Strict).
  With a PIN set, "Yes, allow" asks the PIN, and money-limit saves and website trust ask PIN
  + current code instead of password + code (24-hour wait unchanged). Without a PIN, "Yes,
  allow" now asks password + code. Old account files load without a reset.
- Only my links: a job card line `only my links` (on in the three ready-made cards) blocks a
  link to any website not on the trusted list (card websites and email domains plus the
  dashboard's trusted websites), with or without `https://`. Each blocked link shows on
  "Waiting for you" with "Allow this once" (one exact message, once) or "Always trust this
  website" (password + code, starts after 24 hours, cancellable; a site on the blocked list
  is shown and moved in the same step). Danger links never get a choice. New dashboard page
  "Websites" and admin API routes under `/links/`; sealed store `orto_trusted_sites.db`.
- Phone alerts (D6c, Web Push): the dashboard owner can turn on free alerts per device
  (Settings > "Alerts on this device", password + code + "Are you sure?"). Orto makes its own
  VAPID key pair locally (no account; sealed store `orto_alerts.db`, key file 0600, private
  key encrypted) and encrypts every alert for the device (RFC 8291 aes128gcm, checked against
  the RFC test vector; VAPID ES256 JWT per RFC 8292; built on `cryptography`, no new
  dependency). Alerts go out when an action waits, a money limit raise starts, someone logs
  in from a new device, or the monthly report email fails; the text is fixed and holds no
  customer data, links or amounts (only "N actions wait for you"). A tap opens /dashboard
  and never answers anything. Push addresses: https only, port 443, only the hosts of Google
  FCM, Mozilla, Apple and Microsoft WNS; no redirects, 5-second timeout. Sending runs in the
  background: a failed or slow alert never blocks or allows an action. Devices are stored
  under a keyed id, encrypted, and removable one by one. The dashboard is a home-screen web
  app (manifest + icons); its only script is one same-origin file (the service worker, plus
  the subscribe step on the alerts page only, whose CSP allows `script-src 'self'`); every
  other page keeps the strict no-script CSP.
- Link check (D6b-2): every link in an action's arguments (email body, web address, chat or
  text message, nested JSON) is checked before the action runs, also links without http://,
  with hidden or full-width characters, odd dots, HTML entities, percent-encoding, JSON
  escapes, punycode, user@host tricks, backslashes and every IP form (dotted, decimal, hex,
  octal, IPv6). javascript:/vbscript:/data:/file: links, raw IPs, look-alikes (confusable or
  mixed-alphabet) of the job card's names or of well-known brands, link shorteners and a local
  bad-domain list (`orto/agent_guard/bad_domains.txt` plus your own `bad_domain_files`) are
  BLOCKED with a plain reason; unsure links (one letter off, odd ending, punycode, odd port)
  wait for a person (card line `needs a person for unsure links`, else blocked); trial mode:
  "would block" / "would wait", base blocks stay. No outside service, no new dependency. The
  logbook keeps a keyed hash of the link (`link #...`), never the link; dashboard Logbook >
  Links shows them in plain words. Proof set in tests/test_link_check.py.
  Repair: right-to-left/left-to-right controls in or next to a link-like word are blocked as
  a disguised link; capital I (and 3/4/5) look-alikes are folded before lowercasing, so
  `PAYPAI.COM` / `payp4l.support` are blocked; `data:` with spaces after the colon; a bare
  4-part IP or a short form like `8.8/x` waits for a person (not version numbers, prices or
  amounts per unit); a well-known or allowed name in a host is read as a link on any ending;
  newlines inside href/src values; 6 rounds of percent decoding; the link checker caps its
  input (512 KB, blocked as too large) and its Markdown pattern no longer slows down.
- Proof (D6b-1): sealed proof reports for a chosen period and sealed receipts for one
  logbook decision (HMAC-SHA256 with a key made from the logbook key), downloadable as HTML
  and JSON and checked offline with `python -m orto.audit verify-report FILE`; any edit to
  the file (also one space) fails the check. Reports and receipts hold no message, answer,
  argument or customer text (no subject text or content hash either), only counts, rules and
  Orto's own reasons. The dashboard only hands out files it sealed itself.
  Repair: verify-report compares the WHOLE file (HTML, JSON or email, also the plain words)
  with what Orto writes from the sealed data, finds the format by its one sealed block (not by
  how the file starts) and refuses a file with more than one block; an odd seal (not 64 hex
  digits) is "NOT OK" / 400, never a crash; a period that is not over yet is sealed as
  PARTIAL with the moment it counted up to.
- Monthly sealed report email names the previous report's seal and the chain head, so a
  wiped or reset install shows "previous report missing" in the next email; the logbook
  keeps the "report sent" records for good. No email set up: a warning on the dashboard.
- "Add assistant" from 3 ready-made job cards (support, sales, bookings): read by the normal
  card parser, may only be made narrower than the ready-made card, always starts in trial
  mode, saved after "Are you sure?" (bound to the exact card text) as a new 0600 file, never
  through a link and never over an existing card.
- Smaller default check set: prompt injection, secrets, private data, toxicity (and the job
  card's money limits); every other scanner is under "Advanced", off, in the shipped config.
- Money limits: a stricter job card limit always wins. Orto uses the stricter of the job card
  and a person's dashboard choice per limit (before, a person's choice replaced the card both
  ways, so an emergency lowering on the card was ignored). The job card is the ceiling on the
  money screen.
- A stranger can no longer lock the owner out of the dashboard. The account-wide wait never
  blocks a right password and code; while it is on, a wrong password from an unknown device is
  not revealed. Waits count per address, per known device (signed, keyed `orto_device` cookie)
  and per login for logged-in choices; "Please wait" never uses up an "Are you sure?" token.
- Parallel requests no longer skip the wait: each try is counted before the check, at most 4
  password checks run at once, and the second step re-checks its 5-try limit in one transaction.
- "Move to a new authenticator app" works and cannot be taken over: bound to the login that
  started it, 10 minutes, single-use token, the key is never shown again.
- Every sealed store refuses an older copy put back while Orto runs (the write counter is
  checked at every read and write; the logbook refuses an older counter).
- Login and "Are you sure?" rows carry a keyed tag. Login-side posts need Origin or
  Sec-Fetch-Site. One setup code at a time. The reset token leaves the address bar; the newest
  3 reset links work (at most 3 an hour); forgot-password answers before it sends mail.
- The server trusts `X-Forwarded-For` only from `FORWARDED_ALLOW_IPS` (default `127.0.0.1`;
  was any address).
- Dashboard login of the business itself (never the admin token): one-time setup code on the
  server console, password hashed with scrypt and a strong-password rule, two-step login with an
  authenticator app (codes work once, also inside the same 30 seconds) and 10 single-use backup
  codes (keyed hashes only); an emailed code is the backup second step. A new cookie at every
  login step (no session fixation), HttpOnly SameSite=Strict (Secure over https), 30 minutes idle /
  8 hours at most, a growing wait after wrong tries per address and for the whole account.
- Forgot password needs the single-use 30-minute email link AND an authenticator or backup
  code; the link always points to the configured `site_url`, never the request's Host. A reset
  logs every login out and holds every waiting money limit raise until 24 hours after the reset
  (logbook `password_reset`, `limit_raise_held`).
- The account row carries a keyed MAC: a password hash put in, or a used backup code put back,
  outside Orto makes the store refuse to start. The authenticator key is stored encrypted.
- Dashboard pages: strict CSP without inline styles (Orto serves its own style sheet), no
  JavaScript, no CORS, CSRF token per login, Origin/Sec-Fetch-Site checks.
- Logbook cleanup never hides tampering: before removing old records it checks each one
  (and the links around it); if a record was changed, back-dated, inserted or deleted outside Orto,
  nothing is removed and `verify` keeps reporting it. Store records are never removed. Cleanup's
  "now" is at most one day after the newest record, so a clock that jumps ahead removes nothing early.
- The logbook's anchor now also covers its list of stores and the newest monthly summary:
  deleting or rolling back either is found by `verify` (and stores refuse to open).
- Stores are bound to this install and count their writes in the logbook: a store from another
  install, a different store file, an older copy put back, or old files put back after a reset are
  refused at start. A used Yes is also written to the logbook and checked, so it works only once.
- Money hidden in odd shapes is found on any action: amount words anywhere in a name (`amount_due`,
  `unit_amount_decimal`, `amt`, `balance`, `price_eur`), look-alike letters in names, a currency as a
  list or object or under `unit`, amounts in lists, other digits, `3e2`, `"300 euros"`, and amounts
  inside JSON text. On a card with money rules an amount without a currency counts as money too.
  Unclear always counts as money (fail closed).
- Changing the admin token logs everyone out of the /approvals page at the next start (written to
  the logbook as `logins_wiped`).
- `reset-store` refuses the logbook's own files and any file that is not a store Orto knows.
- Stores are only started fresh on purpose: if a store's file or key is missing or does not match, its seal is
  missing, or both files are gone while the logbook says it existed, Orto refuses to start and names the fix.
  New command `python -m orto reset-store <name> --yes-i-am-sure` (written to the logbook as `store_reset`;
  the next start logs `store_created`).
- Money is found by amount + currency in the arguments (any name, also nested), not only by name words: such
  a call waits for a person and every hard limit applies; on a card without money rules it is blocked.
- Money day totals use the same hardened store as the others (key file, keyed tag, 0600, no symbolic links).
- URLReachability: SSRF guard (public http/https only, every redirect hop checked, parser confusion refused).
- API refuses to start without authentication (explicit opt-out only), constant-time token compare,
  no tracebacks or echoed input in error responses.
- Logs hide prompt and output text by default (`ORTO_LOG_CONTENT=1` to show).
- Dependencies upgraded and pinned.

### Changed
- Dashboard UX fixes, round 1. Changes map, "Money limits": it now shows the limits in
  force and the waiting raises exactly like the Money limits page, and counts every limit
  change (raise or lower) with its date in "What changed" (waiting = amber, in force =
  teal). A wrong PIN, code or password on "Are you sure?" shows the same page again with the
  reason and "N tries left" (a new single-use token; the lockout is not weakened); the
  message tells PIN from code and says "Each code works once. Wait for the next code (up to
  30 s)." Overview: until a PIN exists, one amber line "Set a 6-digit PIN: then Yes takes
  only your PIN" with a button. Login: "Remember this device" is switched off with "needs a
  PIN first" until a PIN exists. The PIN page says the PIN also replaces the password for
  Yes and limit changes. Websites and Payees use one wording: "your PIN and a code (no PIN
  yet: your password and a code)".
- Changes map redesign: parts as a map with number badges, "Waiting" marks, your notes, and
  the same style as the rest of the dashboard.
- Theme switch: Dark, Light or Same as my device (one cookie, no script).
- Phone alerts pile up instead of replacing each other; quiet outcome notes ("done",
  "cancelled") do not buzz; at most 5 alerts at once, then one summary alert.
- Login no longer fails with 403: the dashboard sends `Referrer-Policy: same-origin`, so the
  login form's same-site check works in every browser.
- Once the business has its own dashboard account, the /approvals page no longer takes the
  admin token (it points to "Waiting for you" on the dashboard); the admin token stays for the
  JSON API (automation).
- Money limit store: limits a person sets on the dashboard are remembered and win over the job
  card (so loading the card again cannot undo a lower limit); covered by the helper's digest.
- /approvals page logins, the growing wait after wrong logins and the "Are you sure?" steps are kept in
  `orto_page_logins.db` (keyed hashes only, expiry enforced, single use atomic): a restart logs nobody out.
- Logbook: important records (blocked, waiting, a person's Yes/No, expired approvals, money actions, limit
  changes, store resets) are kept 1 year (`important_days`), ordinary allowed records 90 days. Sealed gap
  markers keep the chain verifiable. Money actions are recorded with check `money_action`.
- Sentence splitting and the Sentiment scanner never download data at run time.
- `/analyze/output` and `/scan/output` return `state` (allowed, cleaned, blocked); `is_valid` is false only when blocked.
- Renamed to Orto (packages `orto` and `orto_api`); tracking removed from the docs site.
- BanCompetitors, Bias and MaliciousURLs no longer ship a default model (license unclear): pass your own model.

### Fixed
- A money limit raise a person cancelled no longer comes back after the 1-year history cleanup.
- An old money totals file (from before stores had a key) is upgraded in place and keeps today's
  totals, instead of needing a reset that set today's spending to zero.
- Monthly summaries count every record even when `retention_days` is shorter than a month.
- Money day totals older than 90 days and finished money-limit history older than 1 year are removed
  (limits in force and pending raises are kept; the limit store stays valid).

### Added
- Dashboard **Changes map** (Owner, Dec 7): `/dashboard/changes` and a button per assistant.
  One assistant as a server-drawn SVG mind map (no script): branches for Actions, Money
  limits, Links / websites, Payees, Customer data & replies, Needs a person, Mode & end date
  and Notes; a changed part glows (amber while a looser change waits, teal when active) with
  a count badge; every node links to a detail view (old -> new, stricter/looser, waiting/
  active/cancelled, time, Cancel for waiting changes through the existing cancel path); a
  list view below for small screens. Owner notes on any node (add, edit, delete, 500 characters,
  encrypted in the new sealed store `orto_owner_notes.db`, reset name `owner_notes`).
- `/dashboard`: Overview (allowed / blocked / waiting today, latest logbook rows), Assistants &
  rules, Logbook (newest first, plain status words and reasons), Waiting for you (Yes/No and
  waiting raises with Cancel), Reports (placeholder), Settings (password, new backup codes, new
  authenticator app, log out everywhere else). "Are you sure?" on every person choice; saving
  money limits and password/two-step changes also ask for the password and a current code.
- Money screen per assistant: "Without asking, each", "Without asking, per day", "Never more
  than, each" per money action (plus all money together); lowering applies at once, raising
  waits 24 hours and can be cancelled; recent money decisions.
- Config `dashboard:` (`site_url`, `secure_cookie`, `smtp` for the business's own mail server);
  new store `accounts` (`python -m orto reset-store accounts --yes-i-am-sure`).
- Guide: docs/get_started/dashboard.md.
- Logbook: sealed monthly summary (counts per helper, check, rule and allowed/blocked), chained, never removed;
  read and check with `python -m orto.audit summary` (also checked by `verify`).
- Logbook: one tamper-evident record per decision (keyed hash chain, anchor file, `python -m orto.audit verify`),
  no prompt or output text stored. API `GET /audit`. See [Logbook](get_started/logbook.md).
- Job card: plain-words rules per AI helper (allowed actions, email domains, websites, money limits per action
  and per day, end date), trial mode ("would block"), helper-bound tokens. See [Job card](get_started/job_card.md).
- Customer data stays inside: after a helper reads a customer's data, outbound actions in that session may only
  go to that customer or internal domains/addresses; session state stored in SQLite as keyed hashes and never reset
  by itself. See [Customer data](get_started/customer_data.md).
- Allowed, but cleaned: output state `cleaned` with card numbers, IBANs, secrets and other people's contact
  details blanked by the new `PrivateData` output scanner; blocking scanners always see the original text.
- `app.unsuppressable_scanners` (default PrivateData, PromptInjection, Toxicity).
- Agent protection: `AgentGuard` checks an agent's planned tool call before it runs (deny by default),
  API endpoint `POST /check/action`. See [Agent Protection](get_started/agent_protection.md).
