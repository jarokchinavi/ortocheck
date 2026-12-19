# Your dashboard

Orto has its own web page for your business at `/dashboard`, for example
`https://orto.your-shop.example/dashboard`. You see what your AI assistants did, answer the
actions that wait for you, and set money limits. It works on a phone and on a laptop.

The dashboard has its **own login for your business**. It is not the admin token from the
config and not anyone else's password.

## First start: make your account

1. Start Orto. The server console (the window or log where Orto runs) shows a box like this:

    ```text
    Orto dashboard, first start: no account yet.
    Open /dashboard/setup and type this one-time setup code:

        3fa9c1-08be22-d41e7a-905c3b
    ```

2. Open `/dashboard/setup`. Type the setup code, your email address and a password.
   The password needs at least 12 characters. A short sentence works well, for example
   "green kettle on a quiet hill". Orto refuses passwords that are easy to guess.
3. Set up an **authenticator app** on your phone, for example Google Authenticator,
   Microsoft Authenticator or 2FAS. Choose "enter a setup key" and type the key Orto shows.
   Then type the 6-digit code from the app. (Scanning a QR code comes in a later version.)
4. Orto shows **10 backup codes** once (the page cannot be opened again). Write them down and keep them somewhere safe. Each
   one works once, in place of a code from the app, for example if you lose your phone.

The setup code works once and stops after 24 hours. A restart makes a new one, but only
while no account exists, and not within 2 minutes of the last start (then the console says
the code was "already shown above"; wait and restart again). Each Orto install has one account. If Orto runs with several
workers, only one of them shows the code; the others say it was "already shown".

**Theme:** the dashboard is dark by default. Choose Dark, Light or Same as my device in Settings, or with the Theme button in the top bar. It is remembered in a cookie on that device.

## Logging in

Logging in takes two steps:

1. Your email address and password.
2. A code from your authenticator app. You can also use one of your backup codes, or ask
   for a code by email ("No phone? Email me a code").

Orto never uses text messages (SMS).

After 30 minutes without use you are logged out, and every login ends after 8 hours.

### Your PIN and "Remember this device"

In **Settings > PIN** press **Set a PIN** and choose a **6-digit PIN**; the "Are you sure?"
page then needs your password and a current code. Easy PINs like `000000` or `123456` are refused.

The PIN also replaces your password when you say Yes or change a limit. Until a PIN exists,
the home page (Changes map) shows "Set a 6-digit PIN" and the login page shows "Remember this device"
switched off ("needs a PIN first"). A wrong PIN or code on "Are you sure?" shows the same
page again with the reason and how many tries are left; each code works once, so wait for the
next code (up to 30 seconds).

With a PIN set, the login page has a **"Remember this device"** box. On that phone or
computer you then only type your PIN when you come back, for up to **30 days** after your
full login (using the PIN does not add days). **"Use my password instead"** is always there.

- After **5 wrong PINs** in total (unlocking, "Yes, allow" and the pages below count
  together), Orto forgets the device and you log in with password and code again.
- A plain **Log out** keeps the device remembered. **Forget this device** (on the PIN page) or
  **Remove** (Settings, list of remembered devices) ends it at once.
- Changing your PIN or password, a password reset and **log out everywhere** forget every
  device.
- A new phone or computer always needs the full login first.
- Remembering only works over `https://` (the browser drops the cookie on plain `http://`,
  except on `localhost`).
- Orto keeps only a keyed hash of the device cookie, and the PIN is stored so that a copied
  file alone cannot be tried against all PINs. Neither is ever written to a log.

Face ID and fingerprint are not used: they come later with a phone app.

After 5 wrong tries, Orto makes you wait before the next try. The wait doubles with every
further wrong try, up to 15 minutes. Orto says "Please wait" when this happens. The wait
counts:

- per address (internet connection) that the tries come from;
- per phone or laptop that logged in before. After a full login, Orto remembers that
  device with a signed cookie. Wrong tries from somewhere else never make it wait.

A stranger cannot lock you out. When many wrong tries come from many places, Orto does
not tell anyone whether a password was right until the code from the app is right too.
Your right password and your right code always work. (If you mistype your password
during such an attack, you only find out at the second step.)

## Forgot your password?

Open "Forgot your password?" on the login page and type your email address. Orto emails
you a link. The link works once, for 30 minutes. Orto sends one link every 5 minutes and at most 3 an hour, and
the newest 3 all work, so someone else asking for a link cannot make yours stop working.
Wrong tries from strangers on the login page never block this page. To choose a new password you **also**
need a code from your authenticator app or one of your backup codes. The link alone is
not enough, and neither is a code sent by email.

After a reset:

- every login (on every phone and laptop) is logged out;
- a raised money limit still waits 24 hours. Any raise that was already waiting now waits
  at least 24 hours from the reset. So does every other waiting loosening: a newly trusted
  website, a website taken off the blocked list, a looser line in an assistant's rules
  file, a newly trusted payee and an assistant waiting to be switched on (and a newly
  trusted email address);
- the reset is written in the logbook.

For this, the config needs your site's address and your own mail server (see below).

## Every choice asks "Are you sure?"

Any choice you make on the dashboard first shows an **"Are you sure?"** page: Yes or No on
a waiting action, cancelling a raise, saving money limits, adding an assistant, making a
proof report or a receipt, and every setting. Nothing
changes until you press the button on that page. The page works once and stops after 5
minutes.

**With a PIN set:**

- **"Yes, allow"** on a waiting action (and "Allow this once" on a link) also asks your
  **PIN**. "No, block" asks nothing.
- **Raising money limits**, **"Always trust this website"**, taking a website off the
  blocked list, **"Add payee"** / **"Always trust this payee"**, adding a trusted email
  address / **"Always trust this address"**, **"Switch on"** an
  assistant and a looser assistant setting (replies to any address, small refunds alone
  again) ask your **PIN and a current code** (no password). Raises, newly trusted
  websites and payees, looser settings and switch-ons still start after 24 hours and can
  be cancelled. A backup code can stand in for the code, never for the PIN.
- **Lowering money limits** (a save that raises nothing) asks only your **PIN** and "Are
  you sure?", so you can lower limits fast in an emergency, also on a phone without the
  authenticator app.

**Without a PIN**, these ask your password and a current code instead; lowering money
limits asks only your password (no code).

Changing your password or PIN, making new backup codes and moving to a new
authenticator app always ask for **your password and a current code**. Only your own wrong
tries on this login can make you wait here; then Orto says "Please wait" and the same
"Are you sure?" page still works after the wait.

**Moving to a new authenticator app**: after "Are you sure?", Orto shows the new key
**once**. Add it to the new app and type the code it shows, within 10 minutes, on the same
login. Until then the old app keeps working.

Your AI assistant's own actions never get an "Are you sure?" page. Orto decides those
with your rules.

## The menu

The home page is the **Changes map** (see below). Its first branch, **Waiting for you**,
holds everything that waits for your Yes or No: actions, held links and payees, raised money
limits and looser changes that wait 24 hours. No answer in time counts as No. A small
number at the top shows how many things wait.

- **Changes map** (home): today's numbers, what waits for you, and one assistant with the
  parts of its rules; open a part to see what changed (see below).
- **Assistants & rules**: each AI assistant with its rules (assistant rules), its money limits,
  **Add assistant**, and a link to **Products**.
- **Products**: the slide switches for the Link check, the Sensitive-data warning, Warning
  words and Trusted recipients (see below).
- **Trusted websites**: the websites your assistants may open links to, and the blocked
  ones. Trusting a website waits 24 hours.
- **Trusted payees**: the people and companies your assistants may pay. Trusting a payee
  waits 24 hours. Coming soon: a **Suppliers** tab with a note and limits for each
  supplier (it is not switched on yet).
- **Suggestions**: when you type in an Add box (warning words, recipients, websites,
  payees), a short list shows what is already in the system. If the same thing is already
  there, the Add button stays off and the server refuses it too ("Already in the system.
  Remove it first to add it again"). A bank account number is only shown when you typed all
  of it, and then masked.
- **Warning words** also match plurals (invoice, invoices; IBAN, IBANs; account numbers).
- **Look-alike links**: a link that is one letter away from a trusted site, or holds its name
  inside a longer name, waits for you ("Looks a lot like ...: check it is the real one").
  Real tricks (a 1 for an l, mixed alphabets, the site name as a subdomain) stay blocked.
- **Trusted recipients**: exact email addresses (never a whole domain) your assistants may
  write to without your Yes, for an assistant that "replies only to the customer". Trusting
  an address waits 24 hours (you can cancel); removing one works at once. A held message
  to an unknown address offers **"Always trust this address"** on the Waiting page. Orto
  keeps only a keyed hash and shows the address masked (like `bo***@example.com`).
- **Warning words**: words or short phrases that make a message wait for your Yes (see
  below). Adding one works at once; removing one needs your PIN and a code and waits 24
  hours.
- **Logbook**: every decision, newest first, with a plain status (Allowed, Blocked, Waiting
  for you, Allowed, but cleaned) and the reason in one line. Older rows from before Dec 7 may
  read "Would block (trial)". The
  logbook keeps no message or customer text. **Receipt** on a row makes a sealed proof of
  that one decision.
- **Reports**: sealed proof reports, and the monthly report email.
- **Settings** (at the bottom of the menu): change your password, make new backup codes,
  move to a new authenticator app, log out everywhere else, turn on alerts on this device
  (see [Phone alerts](phone_alerts.md)).

Alerts pile up: every waiting thing (an action, a held link or payee, a 24 h change) has its
own alert, and it stays until that thing is finished. Then it turns into a short quiet note
("Done: answered.", "Cancelled.", or "No longer waiting." when Orto cannot tell for sure why) that goes away at the next alert.
At most 5 alerts show one by one; the rest are counted in one "N more actions wait for your Yes or No." alert. The dashboard still shows everything.

On a phone the menu is a button at the top that opens the list.

## Changes map

**Changes map** (the home page, and a button on each assistant under Assistants & rules)
shows one assistant at the top, with the parts of its rules as tiles below it: Actions,
Money limits, Links / websites, Payees, Customer data & replies, Needs a person, Mode & end
date, and Notes. At first only the parts are shown; click a part to open it and see its
lines. Click it again or choose **Close** to fold it away.

- A part that changed **lights up** and shows a small number: how many times it changed.
  **Amber** means a looser change is still waiting its 24 hours; **teal** means the change
  is in force. Parts that never changed stay plain.
- An open part (it works without JavaScript) shows what changed:
  the old and the new value, stricter or looser, waiting, active or cancelled, and when.
  A waiting change has **Cancel this change** (it asks "Are you sure?", the old rule stays).
- **Your notes** (your own memory): on any node you can add, edit and delete a short note
  (plain text, at most 500 characters, no "Are you sure?"). The node shows a small square
  with the number of notes; the **Notes** branch collects them all. Notes never change what
  an assistant may do. They are kept encrypted in `orto_owner_notes.db` (reset on purpose
  with `python -m orto reset-store owner_notes --yes-i-am-sure`).
- On a small screen the tiles stack, one per row.

## Simple start and proof (in plain words)

### Add an assistant

Open **Assistants & rules** and choose **Add assistant**. Pick one of three ready-made
Assistant rules:

- **Customer support**: answers questions, looks up a customer's ticket, sends short
  replies. Your AI assistant does small refunds on its own (up to 20 EUR each, 50 EUR a
  day); for larger ones Orto asks you first, and never more than 200 EUR each. Once it
  has read a ticket, its replies go only to that customer's own email address or phone
  number (`replies only to the customer with: send_reply`); searching the help pages and
  refunds send nothing out.
- **Sales questions**: answers questions about products and prices, books a call with
  your sales team (that waits for your Yes). Moves no money.

All three have the line `replies only to the customer`: a reply, email or text message
goes only to the customer the assistant talks with (the `customer_contact` your own system
sends with each check) and to your own addresses and numbers (`internal domain:`,
`internal address:`, `internal number:`). A message to any other address or number waits
for your Yes (PIN, on the dashboard only; the admin key cannot say Yes to it).
- **Bookings**: shows free times, makes, moves and cancels appointments (cancelling waits
  for your Yes). Moves no money. Once it has looked up a booking, its replies go only to
  that customer; the booking actions send nothing out.

The card is shown as plain lines in a text box. You may change it, but only to make it
**stricter**: remove actions, lower amounts, end it sooner (at most 90 days from today),
add "needs a person for:" lines (card syntax for: Orto asks you first), and change the name, job id and job text. A line that allows
more than the ready-made card (a new action, a higher amount, an email domain, "mode:
enforce") is refused, with the reason. Orto reads the text with the same checks as every
Assistant rules file: a line it does not understand is refused, never guessed.

Under the card, two choices:

- **Who replies may go to**: "Replies only to the customer it talks with" (the default)
  or "Replies may go to any address" (looser: it shows in red when you switch the
  assistant on, which asks your PIN and a code and waits 24 hours).
- **Small refunds** (Customer support): "Small refunds go automatically within the
  AI-alone limits" (the default, as before) or "Every refund waits for my Yes" (card line
  `every refund waits for my Yes`; the money limits still apply on top).

### An assistant's settings

Each assistant has a **Settings** button under **Assistants & rules** with the same two
choices. Stricter (replies only to the customer; every refund waits) works at once after
"Are you sure?". Looser (replies to any address; small refunds alone again) asks your PIN
and a code, sends an alert and starts after 24 hours (cancel it under "Waiting for you" on the home page). Orto
writes the change into the assistant's card file; the 24 hours are the same rule as for
every looser line in a rules file. For an assistant from the config (`job_cards`) the page
only shows the settings: the person who runs the server changes the lines in its file.

A new assistant starts with `mode: enforce`. Its rules apply from the first minute:
blocks are blocked and waits wait for your Yes (hard money limits, "only my payees",
"only my links", dangerous links, customer data). After "Are you sure?", Orto saves
the card in the folder `orto_new_cards` next to the logbook (file mode 0600). Then switch
it on from the dashboard (below). The person who runs the server can still do it the old
way instead: add the file to `job_cards` in the config, give the assistant its own token
under `helper_tokens`, and restart.

### Switch on an assistant from the dashboard

Under **Assistants & rules**, each new card shows where it stands:

- **Switch on**: Orto reads the rules file again (the same checks as every assistant rules) and
  shows what the assistant may do. Type your PIN and a code from your authenticator app
  (no PIN set yet: your password and a code). It starts **after 24 hours**; you get an
  alert, and it is in the logbook.
- **Waiting** (time left, **Cancel**): you can cancel until the 24 hours are over. A
  password reset pushes a waiting switch-on back to at least 24 hours from the reset.
- **On**: no restart and no config change are needed. Choose **Show its key (once)**
  (asks your PIN): Orto makes the assistant's token and shows it only this one time. Put it
  in your assistant's system as its bearer token. Orto keeps only a keyed hash, so it
  cannot show it again; **Make a new key** replaces it, and the old one stops at once.
- **Pause** stops it at once (its token is kept; switching it on again waits 24 hours).
  **Switch off** stops it at once and its token no longer works. Both ask only "Are you
  sure?".

Orto checks the card file once more when the 24 hours are over. If the file was changed
while it waited (or before its first use), the assistant is not switched on and the logbook
says so. Once it is on, you may edit its card file on the server: the token stays, no
restart is needed, stricter lines (for example removing an action) work at once, and
looser lines wait 24 hours under **Waiting for you** on the home page ("Looser rule waiting", with
**Cancel this change**), like a raised money limit. A card file that is gone or no longer
parses stops the assistant.

The server's config stays in charge: its `job_cards` work as before and win if a new card
has the same name, and `switch_on: false` under `dashboard:` turns this off (assistants
switched on from the dashboard then stop working). The list is kept in the sealed store
`orto_switched_on.db` next to the logbook (key file 0600); a row changed outside Orto
blocks these assistants instead of guessing (`python -m orto reset-store assistants
--yes-i-am-sure` starts it over, written to the logbook).

### Card numbers, bank account numbers, ID numbers and warning words: a warning, not a silent block

When an assistant's action holds a payment card number, a bank account number (an IBAN) or
an ID number (like a social security number), Orto does not send it. With assistant rules and the dashboard, it **waits for
you** on the Waiting page with a red warning, for example "This message contains a card
number. Send it?". Only you, logged in to the dashboard (password, second step and PIN),
can say Yes; your assistants never can. Your Yes is for
exactly that message, once: a changed message waits again. This happens even for a trusted
email address. The logbook writes the wait, your Yes or No and the send, never the number;
the Waiting page shows no number either. A bank account number (IBAN) is found with or
without spaces, dashes (also long and non-breaking dashes), dots, slashes, commas, colons
or middle dots between its parts, in capitals or small letters, and with a space after the
country letters ("DE 89 3704 ..."); it counts only when it is a real IBAN (the right length
for its country and correct check digits); the warning says "This message
contains a bank account number (IBAN). Send it?" and an IBAN is only ever shown as its first
4 and last 4 characters. Orto does not look for other account numbers.

A payment waits too when it holds a second account number, an ID number or a warning word
besides the payee's own bank account. Only the IBAN in the payee or IBAN field of a payment
itself is let through without a wait.

**Limits you should know.** Orto finds card and bank account numbers written in the formats
above. It does not find them when the writer hides them on purpose in other ways: spelled
out in letters, one letter per space, written backwards, as HTML codes (&amp;#52;...) or in
hex, or with more than three separator characters between two digits or letters. Card
numbers are found with spaces, dots, dashes, slashes, commas, colons, semicolons, bars and
middle dots between the digit groups. The warning is a strong speed bump for a tricked
assistant, not a wall; that is why a message that holds a secret is always blocked, and why
you decide each Yes yourself.

#### Warning words

The **Warning words** page (in the menu) holds a list of words or short phrases. A message
that contains one of them waits for your Yes in the same way, for example "This message
contains the word "invoice". Send it?". The list starts with: invoice, bank details, IBAN,
account number, payment link, routing number. Capital letters do not matter, and only
whole words count ("invoice" catches "Invoice 12", not "invoices"). A word is 2 to 40
characters (letters, digits, spaces, hyphens), at most 50 words.

Every word has a **slide switch** (green and "On", or grey and "Off").

- **Adding** a word works at once and it starts On.
- Sliding a word **On** works at once.
- Sliding a word **Off** asks for your PIN and a code (no PIN yet: your password and a
  code), then waits 24 hours; until then the switch still shows On with "Switching off in
  23 h", the word keeps warning, and **Cancel** works. A word that is Off does not warn.
- A word that is Off can be **Deleted** at once (it protects nothing). A word that is On
  has no Delete button; the server refuses a Delete for it.
- The list holds at most 50 words, On or Off.
- Only the dashboard changes the list: your assistants cannot. If the
  file that holds it is damaged, the starter list applies, all On (`python -m orto
  reset-store warning_words --yes-i-am-sure` starts it over). An older file from before the
  switches is read as it is: every old word is On.
- The logbook writes every add, switch-off request, cancel, switch-off, switch-on and delete, and every wait caused
  by a word (the word, never the message). The words apply to what the assistant sends out
  (the action's arguments), and only where a message can wait for your Yes. Switching the
  **Sensitive-data warning** off (see Products) switches the bank account check and the
  warning words off too.

Passwords, keys and tokens are never released: they stay blocked. Without assistant rules (or
without a place for your Yes) a card number or ID number stays blocked as before.

### Products

The **Products** page (in the menu, after **Assistants & rules**) is the one place where you
turn each product on or off. **Assistants & rules** only has a one-line link to it. It has
three parts:

- **Always on**: the allowed-actions list, the secrets block, the money limits, the job
  card rules and the logbook. They have no switch: nothing can switch them off.
- **Products you can switch**: the **Link check**, the **Sensitive-data warning** (card
  numbers, bank account numbers and ID numbers), **Warning words** and **Trusted
  recipients**. Each has a **slide switch** (green "On" or grey "Off") and one plain
  sentence. Sliding it **On** works at once. Sliding it **Off** asks for your PIN and a code
  from your authenticator app (no PIN yet: your password and a code) and then waits 24
  hours; until then it still shows On with "Switching off in 23 h", and you can press
  **Cancel**; the product keeps running meanwhile. The one exception is **Trusted
  recipients**: switching it off makes Orto stricter (a message to any address other than the
  customer's own waits for your Yes, as if the list were empty), so it asks for your PIN and
  a code but works at once; the addresses on the list are kept, and sliding it back On works
  at once. Trusted websites and Trusted payees have no switch: they follow the assistant rules.
  Only the dashboard can change a switch: your assistants cannot. If the
  file that remembers the choices is damaged, Link check, Sensitive-data warning and Warning
  words stay on, and Trusted recipients counts as off (the stricter state: nothing but the
  customer gets a message without waiting); the page says so. If the file of trusted
  addresses is damaged, Orto still starts, no address is trusted, and the Trusted recipients
  and Products pages say so and what to do (ask the person who runs the server to run
  `python -m orto reset-store recipients --yes-i-am-sure`). Switching **Sensitive-data
  warning** off also switches the Warning words off, and an assistant without rules from you
  (no place for your Yes) then no longer has card and bank account numbers blocked.
- **Coming soon**: a list of names only (only "Message checks"). These products are not
  part of this version yet and cannot be switched on.

A product that is switched off disappears from the menu (Warning words, Trusted recipients)
and its page says "This product is switched off. Switch it on in Products." The Waiting page
does not offer "Always trust this address" while Trusted recipients is off. Every request,
cancel and change is written to the **Logbook**.

### Proof report

Open **Reports**, choose the first and the last day, and choose **Make proof report**. After
"Are you sure?" you get a report with, per assistant: how many actions were **allowed**,
**blocked**, **needed you**, **cleaned** and (old rows from before Dec 7) **would block
(trial)**; the most common
reasons for blocking; and whether the logbook chain checks out (**verified: yes or no**).
Download it as a **web page (HTML)** and as **data (JSON)**. Both hold the same sealed data.

A report holds no message, answer or customer text. Days are UTC days. If the last day
is today or later, the period is not over yet: the report says **PARTIAL** and up to which
moment it counted, and that is part of the sealed data.

### Receipt for one decision

In the **Logbook**, choose **Receipt** on a row. After "Are you sure?" you get a sealed
receipt: when, which check, the verdict, the rule and Orto's own reason, the record's place
and hash in the logbook, and whether the logbook checks out. It holds no message, answer
or customer text, so you can share it, for example with a customer who asks why something
was blocked.

### Checking a report or receipt

Each report and receipt carries a **seal**. On the Orto server, or on any computer with a
copy of the logbook key file (`orto_audit.db.key`), run:

```bash
python -m orto.audit verify-report orto-proof-report-1a2b3c4d5e6f.json
```

It works offline and needs only the key file. It says **OK** and shows what the sealed
data says, or **NOT OK** with the reason. Everything you see in the file is made from the
sealed data, and the check compares the **whole** file with what Orto writes, byte for
byte. So any change (a number, a word, a capital letter, even one space, or a second
sealed block hidden somewhere) makes the check fail. Keep the key file secret: whoever has it can also make
reports.

### Monthly report by email

At the start of each month Orto emails your account's address a sealed report of the
month before. Orto checks this at most once an hour, when the API or the dashboard is
used. Each email names:

- the seal of the **previous** monthly report, and
- the logbook's newest record (the **chain head**).

If Orto was wiped or reset (a new, empty logbook), it no longer knows the previous report,
so the next email says **"Previous report missing"**. The very first email says this too;
after that it should never appear. Keep the emails: together they show the logbook was not
quietly started over. To check an email, save the whole email text, or only the part between
the two marker lines (the lines included), to a file and run `verify-report` on it. A
change to any word of the email makes the check fail.

If email is not set up (the `smtp` settings), the home page (Changes map) and **Reports** show a warning:
monthly reports are not emailed. Make a proof report on the Reports page instead. If an
email could not be sent, the warning says so, and Orto tries again later.

## Money limits: who decides

Open **Assistants & rules**, then **Money limits**. Each type of payment has its own row:
**Refunds** (money back to a customer for an order) and **Payments to
suppliers** (paying a supplier's invoice). Each row shows three coloured zones that say who
decides, three boxes, and one plain sentence, for example: "Up to 20 EUR, the AI assistant
refunds on its own. From 20 to 200 EUR, it asks you first. Over 200 EUR, never."

| Box | Zone | What it means |
| --- | --- | --- |
| Pays by itself up to: each time | green | Up to this amount, your AI assistant does it on its own. Above it, Orto asks you first: nothing happens until you say Yes or No. |
| Pays by itself up to: per day | green | Up to this total per day, your AI assistant does it on its own. Above it, Orto asks you first. |
| Never, even with your Yes | red | Above this amount Orto **blocks** the action, even if you say Yes. |

Between the green and the red amount is the amber zone: Orto asks you first.

A row **All money together** has the limits for every kind of money action added up.
An empty box means "none". For "Pays by itself up to" that means Orto always asks you first. For
"Never, even with your Yes" it means there is no hard limit in that row.

- The **assistant rules are the ceiling**. You can make a limit stricter here, or raise it back up
  to what the assistant rules say. You cannot go above the assistant rules. Only the person who runs
  Orto can change the assistant rules.
- If the assistant rules themselves become stricter (for example in an emergency), that applies at
  once, also when you had set something else here. Orto always uses the stricter of the
  two.
- **Lowering** a limit works at once. It asks only your PIN and "Are you sure?" (no
  PIN set: your password); raising asks your PIN and a code.
- **Raising** a limit waits **24 hours**, like a bank does. Until then the old limit stays.
  The waiting raise shows on the money page and under "Waiting for you" on the home page with a **Cancel**
  button. A cancelled raise does not come back.
- What you set here is remembered. Assistant rules that allow more do not undo it.
- Under the boxes you see the latest money decisions of that assistant.

### After a store reset: "Check and save your money limits"

When the person who runs the server resets a money or trust store on purpose
(`python -m orto reset-store limits`, or `money`, `payees`, `sites`, `card_changes`),
the protections in it are gone (your lowered limits, waiting raises, trusted payees and
websites). So until you have looked at the limits again:

- **every** payment and refund of every assistant waits for your Yes, also small ones
  that would go alone; the "never" limits still block;
- at the next start Orto ends every dashboard login and forgets every remembered device:
  log in with your password and a code from your authenticator app (the PIN alone does
  not open the dashboard); you get an alert, and it is in the logbook;
- every page shows **"Check and save your money limits"**. Open each assistant's **Money
  limits**, check the boxes and press **Save limits** (your PIN and a code), also when you
  change nothing. From then on that assistant's money follows its limits again.

Orto reads this from the logbook, so it works after a restart and in every worker. Without
a logbook Orto cannot tell a reset from a first start.

## The admin token

The admin token from the config is for programs (the API), for example to read the
logbook or answer from your own tools. It does not log in to the dashboard. Once your
account exists, the old `/approvals` page no longer takes the admin token: it shows a link
to the home page of the dashboard, where **Waiting for you** is.

A program with the admin token can answer plain waiting actions (Yes or No) through the
API **without** the two-step login. It can **never** say Yes to a payment held by "only my
payees", to an action held by "only my links", to a reply to an address that is not the
customer's or to an action with a card number or ID number in it: the API (and the old `/approvals` page) refuses with "Approve this on your
dashboard (PIN)", where the account or the link reason is shown. No still works. It
can **start** a looser trust change (trust a website, take a website off the blocked
list, trust a payee, or "Always trust" from a held link or payment) only together with the
dashboard owner's password: send `owner_password` in the request body. Without it, with a
wrong one, or before the dashboard account exists, the API refuses with a plain message and
nothing is changed. Wrong passwords count toward the same lockout as the dashboard login.
The change still waits 24 hours, sends the alert and can be cancelled; the logbook says
"started via admin key + owner password" (never the password). Removing a payee or website,
blocking a website and cancelling a
waiting change still work with the admin token. A money action checked with the admin token and no assistant
(no assistant rules) are always blocked: money only moves for an assistant with its own assistant rules,
token and limits. Keep the admin token as secret as a password, and give it only to your
own tools.

## Settings in the config

```yaml
dashboard:
  site_url: https://orto.your-shop.example   # needed for the forgot-password link
  secure_cookie: true                       # when a proxy in front of Orto ends https
  smtp:                                     # your own mail server
    host: mail.your-shop.example
    port: 587
    security: starttls                      # or "tls" for port 465
    username: orto@your-shop.example
    password: ${SMTP_PASSWORD:}             # keep the password in an environment variable
    from_address: orto@your-shop.example
  switch_on: true                           # false: no switching on assistants from here
```

Orto uses `site_url` for the link in the email. It never takes the address from the
request, so nobody can make Orto send a link that points to another site. Orto always
sends mail over an encrypted connection. When you open the link, Orto moves the token
from the address bar into a short-lived cookie.

### Behind a proxy

The wait after wrong tries counts per client address. If a proxy (for example nginx or a
load balancer) sits in front of Orto, every visitor seems to come from the proxy. Then
tell Orto which proxy it may trust for the real address (the `X-Forwarded-For` header):
set the environment variable `FORWARDED_ALLOW_IPS` to the proxy's address, for example
`FORWARDED_ALLOW_IPS=10.0.0.5`. The default is `127.0.0.1` (a proxy on the same machine).
Never use `*`: then anyone can make up an address and skip the wait.

## Where it is kept

The account is kept in `orto_accounts.db`, next to the logbook. Its key is in
`orto_accounts.db.key`, which only Orto can read (file mode 0600).

- The password is stored as a slow hash (scrypt), never as it is.
- The authenticator key is stored encrypted.
- Backup codes, login cookies, email codes and reset links are stored only as keyed hashes.
- Logins and "Are you sure?" pages carry a keyed tag. A row changed outside Orto is refused.
- If anyone changes the file outside Orto, Orto refuses to start. It does not guess.
- If anyone puts an older copy of the file back while Orto runs (for example to make a
  used backup code work again), Orto notices and refuses. This holds for every store.

To start over on purpose, stop Orto and run
`python -m orto reset-store accounts --yes-i-am-sure`. This is written to the logbook.
The next start prints a new setup code.

## Not yet

- A QR code to scan (you type the key for now).
