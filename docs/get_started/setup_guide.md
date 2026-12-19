# Setup guide: from an empty server to your first decision

This guide is for the person who runs your business's server. You do it once. At the end,
your AI assistant asks Orto before it acts, and Orto answers: **allowed**, **blocked** or
**waiting for you**.

Every command here was run on a clean copy, with made-up data. The text under "You should
see" is what that run printed.

**Plan for two days.** Switching on an assistant takes 24 hours (like a bank waiting
time). So on day 1 you do steps 1 to 5 and press **Switch on** (step 6). On day 2 the
assistant is on, you get its key, and you finish steps 6 to 9.

**Same-day test (for the person who runs the server).** To try Orto in one afternoon, skip
the dashboard switch-on: use the "For server admins" box in step 6. It lists the assistant
rules in the settings file and gives the key yourself, and it works after a restart.

## What you need

- A server you control, with Python 3.10, 3.11 or 3.12.
- A phone with an authenticator app (for example Google Authenticator, Microsoft
  Authenticator or 2FAS). The same phone can get Orto's alerts.
- Your AI assistant's program, which can make one short web request before each action.
- A mail server (optional). It is needed for the monthly report and for "forgot password".

Use a terminal on the server, in the `orto` folder. Orto runs in the background after
`./install.sh`.

## Step 1. Install and start Orto

In a terminal on your server:

```bash
git clone https://github.com/jarokchinavi/ortocheck.git
cd orto
./install.sh
```

The first run takes a few minutes. It installs the Guard, the dashboard and the API only
(no heavy AI software). The script does this:

- It checks that Python 3.10, 3.11 or 3.12 is there.
- It makes a folder `orto-data` with your settings file `scanners.yml` and a private file
  `orto.env` that holds Orto's admin token (a long random secret for programs). Both files
  are private (mode 0600). The token is never printed. Never share it.
- It installs Orto in `.orto-venv`, starts it, and waits until it answers.
- It does not need `sudo` or an outside account.

Good to know:

- You can run `./install.sh` again at any time. It never overwrites your settings or your
  keys. If Orto already runs, it says so.
- `./install.sh --port 9000` uses another port (the default is 8000).
- `./install.sh --docker` uses `docker compose` instead of a virtual environment (you need
  docker and the compose plugin).
- `./install.sh --dry-run` only shows what it would do (the install and start lines are
  marked "would run"). `./install.sh --config-only` only
  writes the settings and the token.
- Orto only listens on `127.0.0.1`: only this server can reach it. For the outside, put a
  proxy with https in front (for example Caddy or nginx). Never send the admin token or
  logins over plain http. See "Phone alerts" below.

You should see: "Orto is running." and the dashboard address.

> **Other ways to install**
>
> Without the script, you can install by hand (Python 3.10, 3.11 or 3.12):
>
> ```bash
> python3 -m venv venv
> source venv/bin/activate
> python -m pip install . ./orto_api
> cd orto_api
> echo "export AUTH_TOKEN=\"$(python -c 'import secrets; print(secrets.token_urlsafe(32))')\"" > orto.env
> chmod 600 orto.env
> source orto.env
> uvicorn app.app:create_app --factory --host 127.0.0.1 --port 8000
> ```
>
> This route is for people who know Python. Orto's settings file is
> `orto_api/config/scanners.yml`, the private file `orto.env` (the admin token) and the
> logbook files are in the `orto_api` folder, and there is no `orto.log`: uvicorn prints the
> start-up log, with the setup code (step 2), in the terminal where you started it. The rest
> of this guide names the files as the script makes them (in `orto-data`), so use the
> folders above instead.
>
> The `orto_api` folder is the one in the Orto download you installed from. The starter
> settings file does not come with the installed program. If you start Orto from another
> folder (or there is no `orto_api/config` folder), copy it from the download first. Run this
> in the folder where you start uvicorn, with the path of your download in place of
> `/path/to/orto`:
>
> ```bash
> mkdir -p config && cp /path/to/orto/orto_api/config/scanners.yml config/scanners.yml
> ```

## Step 2. Find the setup code

The script does not print the setup code. It is in Orto's start-up log:

```bash
tail -n 20 orto-data/orto.log
```

(With `--docker`, run the command that the script printed: `docker compose -f
orto_api/docker-compose.yml logs orto-api`.) You see a box like this:

```text
================================================================
Orto dashboard, first start: no account yet.
Open /dashboard/setup and type this one-time setup code:

    312d73-a82cd9-828c43-311632

It works once, for 24 hours (a restart makes a new one).
================================================================
```

Copy the setup code. The log is private because it holds this code. Do not print the whole
log: it gets long. If the box is not in the last 20 lines, use `grep -A6 "first start"
orto-data/orto.log`. Check that Orto answers:

```bash
curl http://127.0.0.1:8000/healthz
```

You should see: `{"status":"alive"}`

## Step 3. Make your account

1. Open `/dashboard/setup` on your Orto address, for example
   `http://127.0.0.1:8000/dashboard/setup`.
2. Type the setup code, your email address and a password, and the same password again.
   The password needs at least 12 characters. A short sentence works well. You may also type
   your name and your company (both optional; they show on your proof reports and can be
   changed later in **Settings**, **About you**). Press **Make my account**.
3. Orto shows a setup key (letters and numbers). In your authenticator app, add an account,
   choose "enter a setup key" and type the key. The app shows a 6-digit code. Keep the key
   until you have the backup codes: if you leave this page, start again from `/dashboard`.
4. Type that code into Orto and press **Turn on two-step login**.
5. Orto shows **10 backup codes**. Write them down and keep them somewhere safe. Each
   one works once, instead of a code from the app.
6. Tick **I saved my backup codes**, then press **Continue**. You can reload the page until
   you press **Continue**; after that it cannot be opened again, so save them first.

You should see: the dashboard home page (the **Changes map**), with 0 allowed and 0 blocked
today. Saving your name or company does not count as an allowed decision.

If you close the page before the end, open `/dashboard` and log in with the same email and
password. Orto continues the setup where you stopped.

Each code from the app works **once**. When Orto asks for a code twice in a row (for
example two changes one after the other), wait for the next code (up to 30 seconds). A wrong
or used code changes nothing, but it is written in the logbook as a "Wrong try".

More about the account and the login: [Your dashboard](dashboard.md).

## Step 4. Set your PIN

A PIN is 6 digits. With it, you type fewer codes every day.

1. On the dashboard, open **Settings**, then **PIN and remembered devices**, and press
   **Set a PIN**.
2. Choose a 6-digit PIN. Easy ones like `000000` or `123456` are refused. On the "Are you
   sure?" page, type your password and a current code from your authenticator app, then
   confirm.
3. Next time you log in, tick **Remember this device** on the login page. On that phone or
   computer you then only type your PIN, for up to 30 days after your full login.
   **Use my password instead** is always there.

After 5 wrong PINs, Orto forgets the device and you log in with password and code again.
Remembering only works over `https://` (and on `localhost`). From here on, the PIN also
asks "Yes, allow" on waiting actions and switching on an assistant. More: "Your PIN and
Remember this device" in [Your dashboard](dashboard.md).

Two menu items you will meet: **Trusted websites** is the list of websites your assistant
may send links to. **Trusted payees** is the list of bank accounts it may pay without asking
you first. Both start empty, and a new entry starts after 24 hours.

## Step 5. Pick a ready-made set of assistant rules

1. On the dashboard, open **Assistants & rules**, then **Add assistant**.
2. Pick one: **Customer support**, **Sales questions** or **Bookings**. Press **Use this one**.
   These three sets have the line `only my links`: a link to any website that is not on your
   trusted list is **blocked** for the assistant (it gets "Blocked"). You see it on the
   **Waiting** page, where you can **Allow this once** or **Always trust this website**.
   A look-alike of one of your trusted websites or of a well-known one (like `paypa1.com`) is
   blocked with no button at all.
   More: "Only my links" in [Link check](link_check.md).
3. **Trust the websites you really use, on day 1.** Open **Assistants & rules**, then
   **Trusted websites**, and add the 5 to 10 websites your business really uses (your own shop, your
   help pages, your shipping company). With `only my links`, every other website is blocked,
   and a new trusted website starts to work only after 24 hours, so do this today.
4. You see the rules in plain lines. You may make them stricter: remove actions, lower
   amounts. You cannot make them looser here. Leave them as they are for now. Below the
   rules are two choices: **Who replies may go to** (keep "Replies only to the customer it
   talks with": a message to any other address waits for your Yes) and, for Customer
   support, **Small refunds** ("go automatically within the AI-alone limits", or "every
   refund waits for my Yes"). You can change both later under the assistant's
   **Settings**; making one looser asks your PIN and a code and waits 24 hours.
5. Press **Check and save**, then **Yes, save it**.

You should see: "Assistant saved", with a file name such as
`.../orto_new_cards/support-assistant.card`. The file is in a new folder, `orto_new_cards`,
next to the logbook (with `./install.sh`: in `orto-data`).

What each set allows (all apply the real rules from the first day and run for 90 days from today):

| Set | Assistant name | Actions it may use |
|---|---|---|
| Customer support | `support-assistant` | `search_help_pages`, `read_ticket`, `send_reply`, `issue_refund` |
| Sales questions | `sales-assistant` | `search_products`, `send_reply`, `book_sales_call` |
| Bookings | `bookings-assistant` | `check_free_times`, `find_booking`, `make_booking`, `move_booking`, `cancel_booking`, `send_reply` |

The rest of this guide uses **Customer support**. For another set, use its name and actions.
The money limits, the actions that wait for your Yes and the other lines are explained in
[Assistant rules](job_card.md).

## Step 6. Switch on the assistant, and get its key

**6a. The actions are already listed.** Orto blocks every action that its settings file
does not list. The starter settings (`orto-data/scanners.yml`) already list every action of
the three ready-made sets, so for them you change nothing. Only if your assistant has an
action of its own, add it under `agent_guard:` then `tools:` (keep the same indent):

```yaml
agent_guard:
  tools:
    my_own_action:
      kind: plain
```

**Payment actions.** The dashboard cannot add a payment action yet: it only lets you
remove actions from a ready-made set. To test an assistant that pays, make a rules file by
hand and list the action in the settings file. The tool entry is three lines:

```yaml
agent_guard:
  tools:
    pay_vendor:
      kind: plain
```

In your rules file, the line `may pay with pay_vendor` makes it a money action. Add money
limits too (see [Assistant rules](job_card.md)), then list the file under `job_cards:` as
shown in the admin note below.

`kind: plain` means Orto checks only the action's name and the common dangers (secrets,
links, money). Details: [Agent protection](agent_protection.md). Then restart Orto: stop it
with `kill $(cat orto-data/orto.pid)`, then run `./install.sh` again. (With `--docker`, the
settings file is `orto_api/config/scanners.yml`; run `./install.sh --docker` again.)

**6b. Switch it on.** On the dashboard:

1. Open **Assistants & rules**. Find your assistant. It shows where it stands.
2. Press **Switch on**. Orto reads the assistant rules again and shows what the assistant may do.
3. Type your PIN and a code from your authenticator app. (No PIN yet: your password and a
   code.)
4. The assistant starts **after 24 hours**, like a bank waiting time. You get an alert, and
   it is in the logbook. Until then you can press **Cancel**.
5. When it says **On**, no restart is needed. The key only shows after the 24 hours
   are over, so come back tomorrow for it (and for step 7). Choose **Show its key (once)** and type
   your PIN (no code needed: seeing the key gives the assistant nothing new). Orto shows the
   assistant's own key **one time only**. Copy it now and keep it
   private: Orto keeps only a scrambled copy and cannot show it again. If you lose it,
   press **Make a new key**. The old key stops at once.

This key only works for that assistant, and only for asking Orto about actions. **Pause**
stops the assistant at once. **Switch off** stops it at once and its key no longer works.

Orto checks the assistant rules again when the 24 hours are over. If you changed the rules file after
you switched it on, the assistant is not switched on. To change the rules: switch it off,
change it, switch it on again.

> **For server admins**
>
> You can also list the file with the assistant rules in the settings file and give the key yourself. This
> works as before and wins if an assistant made on the dashboard has the same name. Add it, restart Orto, and
> make the key in `orto.env`. The file `orto.env` (the one from step 1) uses `export` lines, so
> add one more line with the same style, then run `source orto.env` before you start Orto:
>
> ```bash
> export SUPPORT_HELPER_TOKEN="<a long random secret, at least 16 characters>"
> ```
>
> Then add these two blocks at the end of `orto_api/config/scanners.yml` (the starter file has
> neither block). Use a new name for each extra assistant:
>
> ```yaml
> job_cards:
>   - ./orto_new_cards/support-assistant.card
>
> helper_tokens:
>   - token: ${SUPPORT_HELPER_TOKEN:}
>     helpers: [support-assistant]
> ```
>
> The key must be different from the admin token and at least 16 characters long. To turn
> off switching on from the dashboard, set `switch_on: false` under `dashboard:`. Then
> assistants switched on from the dashboard stop working.

## Step 7. Connect your AI assistant

(You need the assistant's key from step 6, which only shows after the 24-hour wait. If it
is not On yet, come back tomorrow.)

**The quick way.** On **Assistants & rules**, press **Connect** next to the assistant. Orto
shows where it stands (switched on, its key, the first question heard) and copy-ready code
with Orto's address, the assistant's name and one of its own actions. It needs only
Python 3. When you press **Show its key (once)**, the same code shows with the key filled
in. Run it, then press **Check again**: "Last heard" shows that Orto got the question.
The steps below do the same with the helper that comes with Orto.

Your AI assistant's program asks Orto before each action, and follows the answer. Orto
includes a small Python helper for this: `orto/client.py`. It uses only Python's standard
library. It never lets an action go ahead by accident: if Orto cannot be reached or the
answer is odd, the action is not allowed.

Make a file `ask_orto.py` in the `orto` folder. These are three made-up actions:

```python
import os
from orto.client import OrtoClient

client = OrtoClient(
    "http://127.0.0.1:8000",
    token=os.environ["SUPPORT_HELPER_TOKEN"],
    helper_id="support-assistant",
)

# Three made-up actions. Orto answers allowed, blocked or waiting.
actions = [
    ("search_help_pages", {"query": "opening hours"}),
    ("send_email", {"to": "ann@example.com", "body": "Hello"}),
    ("issue_refund", {"order": "A-1001", "amount": "150.00", "currency": "EUR"}),
]
for tool, args in actions:
    d = client.check_action(tool, args, session_id="chat-1")
    print(tool, "->", d.state, "-", d.reason)
```

- `token` is the assistant's own key from step 6. Before you run the file, put the key in
  your terminal: `export SUPPORT_HELPER_TOKEN="<the key Orto showed>"`.
- `helper_id` is the assistant's name in the assistant rules (the `helper:` line).
- `session_id` is one stable id for each conversation with a customer. Never reuse it for
  another conversation.
- An action that reads customer data (`read_ticket` in this set) also needs the customer's
  id: `client.check_action("read_ticket", {"ticket": "T-1"}, session_id="chat-1",
  customer_id="cust-42")`. Without it, Orto blocks the action. More: [Customer
  data](customer_data.md).
- `replies only to the customer` (on in all three sets): send the customer's own email
  address or phone number from **your own system** (never from the AI) with each check:
  `client.check_action("send_reply", {"to": "ann@example.com", "text": "Hi"},
  session_id="chat-1", customer_contact="ann@example.com")`. A reply to that contact, or
  to your own addresses, goes ahead; a reply to any other address waits for your Yes.

In your real program, run the action only when `d.allowed` is true. When `d.state` is
`"waiting"`, tell the customer that a person must say Yes first.

**After you say Yes on the dashboard, the assistant must ask again**: the same action, the
same `session_id`, and the `approval_id` from the first answer. Orto does not call your
program. Without the `approval_id` the action stays "waiting". A Yes works once.

```python
d = client.check_action("issue_refund", args, session_id="chat-1")
# ... later, after you pressed Yes:
d = client.check_action("issue_refund", args, session_id="chat-1", approval_id=d.approval_id)
```

More: [Asks you first](ask_a_person.md).

Run it (in the `orto` folder):

```bash
.orto-venv/bin/python ask_orto.py
```

## Step 8. Watch the first decisions

The new assistant uses the **real rules** from the first minute: what the rules block is
blocked, and what needs your Yes waits for you (money limits, "only my payees", "only my
links", dangerous links, customer data).

You should see:

```text
search_help_pages -> allowed - The tool is allowed and its arguments passed all checks.
send_email -> blocked - Blocked: an email recipient domain is not on the allow-list.
issue_refund -> waiting - Waiting for a person: the amount is over what this assistant may move without asking.
```

Now open **Logbook** on the dashboard. You should see the three rows: `send_email` is **Blocked** (the recipient's email domain is not on the allow-list) and
`issue_refund` is **Waiting for you** (150 EUR is more than the assistant may refund on its
own). Open **Waiting for you** (the first branch on the home page) to say Yes or No.

Let your assistant work like this for a few days. Look at the **Blocked** and **Waiting
for you** rows. If one of them is something your assistant should be allowed to do, change
the assistant rules (switch off, change, switch on). Dangers such as deleting files or sending
passwords are always blocked. More: [Logbook](logbook.md).

## Step 9. Your first real decision

The rules already apply. Run your helper again if you like:

```bash
.orto-venv/bin/python ask_orto.py
```

You should see:

```text
search_help_pages -> allowed - The tool is allowed and its arguments passed all checks.
send_email -> blocked - Blocked: an email recipient domain is not on the allow-list.
issue_refund -> waiting - Waiting for a person: the amount is over what this assistant may move without asking.
```

This is the first real decision. Open **Waiting for you** on the dashboard home page. You see "Refund of
150.00 EUR". Press **Yes, allow** (and confirm with "Are you sure?": type your PIN), and your
assistant may do that one action, once. Say nothing, and after 30 minutes it counts as No.

Good to know:

- The ready-made assistant rules end 90 days from the day you made it. After that day, every action is
  blocked. To go on, change the `ends on:` line in the assistant rules file and switch the assistant off and on again (the rules are checked again).
- The Customer support and Bookings sets read customer data (`reads customer data with:`).
  After such a read, Orto blocks every other action in that conversation, so a reply could
  not be sent. If an action only answers in the same chat and sends nothing out, change its
  line in the assistant rules file to `may use send_reply which sends nothing out`. More:
  [Customer data](customer_data.md).
- Orto checks the links in your assistant's actions too. See [Link check](link_check.md).
- A message with a card number, a bank account number (IBAN), an ID number or one of your
  **Warning words** (menu; it starts with invoice, bank details, IBAN, account number,
  payment link, routing number) waits for you with a red warning ("This message contains a
  card number. Send it?"). Only you can say Yes, on the dashboard. Passwords and keys are
  always blocked.
- Each product (Link check, Sensitive-data warning, Warning words, Trusted recipients) has a
  slide switch on the **Products** page in the menu. On works at once; Off asks for your PIN
  and a code and waits 24 hours (Trusted recipients: at once, because Orto gets stricter).
- Your assistant may write to an address that is not the customer's (a partner, your
  accountant)? Add that exact address under **Trusted recipients** in the menu, or press
  **Always trust this address** on a waiting message. It counts after 24 hours.

## Step 10. Phone alerts

Orto can send a short alert to your phone when an action waits for you. No app store and no
account. An alert never holds customer data, links or amounts.

1. **iPhone and iPad only:** open your dashboard in Safari, tap **Share**, then **Add to Home
   Screen**. Open Orto from the home screen and log in there. Alerts only work from the home
   screen.
2. Log in to the dashboard on the phone.
3. Open **Settings**, then **Alerts on this device**, and press **Turn on alerts on this
   device**.
4. Answer "Are you sure?" with your password and a code from your authenticator app.
5. Press **Turn on alerts** and allow alerts when the phone asks.

You should see: a test alert, "Alerts are on for this device."

The browser only allows alerts on a secure address (`https://`). Put a proxy that handles
https in front of Orto, and tell Orto your address and the proxy in the settings file:

```yaml
dashboard:
  site_url: https://orto.your-shop.example
  secure_cookie: true
```

Also set the environment variable `FORWARDED_ALLOW_IPS` to the proxy's address (see "Behind a
proxy" in [Your dashboard](dashboard.md)). If your settings file already has a `dashboard:`
section, add these lines to it. Do not make a second one. More about alerts: [Phone alerts](phone_alerts.md).

## Step 11. A mail server (optional)

With a mail server, Orto can email the monthly report and the "forgot password" link. Without
one, the dashboard shows a warning, and you make proof reports yourself on the **Reports**
page.

1. Add this to the settings file (replace the made-up values with your own). If a `dashboard:`
   section already exists, add the lines to it:

    ```yaml
    dashboard:
      site_url: https://orto.your-shop.example
      smtp:
        host: mail.your-shop.example
        port: 587
        security: starttls
        username: orto@your-shop.example
        password: ${SMTP_PASSWORD:}
        from_address: orto@your-shop.example
    ```

    - `site_url` is the address people open. Orto uses it for the link in the email.
    - `port` and `security`: use `587` with `starttls`, or `465` with `tls`.
    - `username` and `password` log in to your mail server. Keep the password in the
      private file, not in the settings file.
    - `from_address` is the sender of Orto's emails.

2. Put the mail password in the private file:

    ```bash
    echo 'SMTP_PASSWORD=your-mail-password' >> orto-data/orto.env
    ```

3. Restart Orto (stop it with `kill $(cat orto-data/orto.pid)`, then run `./install.sh` again).

You should see: the warning "Monthly sealed reports are NOT emailed" is gone from
the home page (the **Changes map**).

Test it. Open the dashboard's login page, press **Forgot your password?**, and type your
email address. An email arrives with "Choose a new Orto password" and a link. The link works
once, for 30 minutes. To choose a new password you also need a code from your authenticator
app or a backup code. Orto sends one link every 5 minutes, and at most 3 an hour.

Orto always sends mail over an encrypted connection and checks the mail server's
certificate. The monthly report is described in [Your dashboard](dashboard.md).

## Step 12. Check the logbook

Orto writes every decision in the logbook. Nobody can change it quietly. Check it now and
then. In the `orto` folder:

```bash
.orto-venv/bin/python -m orto.audit --path orto-data/orto_audit.db verify
```

You should see:

```text
OK: 22 records, chain intact.
Head: 22:93e3a776cf80a313cfac149bdc4884f107774343c43ca5d06fc2c0cc5d12c062  (copy this somewhere else; check later with --expect-head)
```

Copy the `Head:` line somewhere else, for example into an email to yourself. Later, check
that this record is still there:

```bash
.orto-venv/bin/python -m orto.audit --path orto-data/orto_audit.db verify --expect-head "22:93e3a776..."
```

(Use your own full line, from `Head:` on. It should say `OK` again.) To make a proof report, open **Reports** on the dashboard, choose
the first and last day, press **Make proof report**, confirm, and download the data (JSON)
file. Then check the file:

```bash
.orto-venv/bin/python -m orto.audit --path orto-data/orto_audit.db verify-report orto-proof-report-f7cb62814870.json
```

You should see: `OK: sealed by this Orto (install ...) and not changed.` followed by the
report. If you change even one letter of the file, you see `NOT OK` and the reason.

Keep the key file `orto-data/orto_audit.db.key` safe. Do not lose it. More: [Logbook](logbook.md).

## Help and the tour

- **Help** (in the menu and at the top of every page) lists short topics. Each one starts a
  guided tour that shows you the right button on the right page.
- The first time you open the home page after logging in, a welcome card offers the tour.
  It shows once. Press **Start** or **Not now**.
- To start the tour again, open **Help** and pick a topic. One step shows the **Products** page.
- **Something does not work** (in Help) is a page where you write a short note: what you
  did, what you expected, what happened. The note is saved only on your own server. Copy it
  and send it to the person who set up Orto for you. Do not type passwords or customer
  details.
- **Settings**, **About you** holds your optional name and company.

## When something goes wrong

- **`./install.sh` stops with "Python 3.10, 3.11 or 3.12 is needed".** Install one of them, or
  run `./install.sh --docker`.
- **`./install.sh` says "Orto did not answer in 2 minutes".** Read the log it names
  (`orto-data/orto.log`). The port may be taken: run `./install.sh --port 9000`.
- **Orto does not start: "Authentication is not configured".** The admin token is missing.
  Check that `orto-data/orto.env` exists and has `AUTH_TOKEN`. Start Orto with
  `./install.sh`, which reads that file.
- **Orto does not start and shows a line of the assistant rules.** Orto does not understand that
  line, and it never guesses. Fix or remove the line. See [Assistant rules](job_card.md).
- **I lost the setup code.** While no account exists, a restart prints a new code in
  `orto-data/orto.log`. If you restart within 2 minutes of the last start, Orto says the
  code was "already shown above". Wait 2 minutes and restart again. After the account
  exists, there is no setup code any more.
- **I lost my phone.** Log in with one of your 10 backup codes, then move to a new
  authenticator app in **Settings**.
- **Orto says "Please wait".** There were too many wrong tries. Wait a few minutes and try
  again.
- **I lost the assistant's key.** Orto cannot show it again. On the dashboard, open
  **Assistants & rules** and press **Make a new key**. The old key stops at once.
- **The assistant does not start after 24 hours.** The assistant rules were changed after you
  switched it on, and the logbook says so. Switch it off, then on again.
- **Switch on is missing on the dashboard.** The server owner may have set
  `switch_on: false` under `dashboard:` in the settings file.
- **Every action is blocked: "This tool is not on the allow-list".** The action is missing
  from `agent_guard:` in step 6a. Add it and restart.
- **Every action is blocked: "there is no assistant rules for this assistant"** ((the message may still say "job card"; it means the assistant rules)). The `helper_id` in
  your program does not match the `helper:` line of the assistant rules, or the assistant is not
  switched on yet (step 6b).
- **Your program gets 401 or 403.** 401 means the key is wrong. 403 means the key belongs to
  another assistant than the `helper_id`.
- **The helper says `unavailable`.** Orto cannot be reached (is it running, is the address
  right). The action is not allowed until Orto answers.
- **A step says "No module named ...".** An extra package is missing. Install it with
  `.orto-venv/bin/python -m pip install`.
- **`verify` says BROKEN.** Someone changed or removed a record, or a file is missing or
  was put back from an older copy. Do not delete anything. See [Logbook](logbook.md).

## What does not work yet

- Orto is not on a package index (a package on PyPI called "orto" is not ours): the install uses this
  folder.
- The extra `.[onnxruntime]` now installs with Orto's pinned `transformers` 5.x: it is
  plain `onnxruntime` (Orto loads the published `.onnx` files itself; `optimum` has no
  release for transformers 5.x). This guide only uses the action check, which needs no model.
- Orto itself speaks plain `http`. For `https` (needed for phone alerts and "Remember this
  device") you need a proxy in front of it. `./install.sh` does not set one up.
- `./install.sh` was not tried on a different machine than the one it was written on, and
  there is no script to stop or update Orto: stop it with `kill $(cat orto-data/orto.pid)`.
- Turning on alerts in a phone browser, receiving an alert and the monthly report email were
  not tried (they need a phone, a public address, or a month).
- Changing assistant rules is done in the assistant rules file, and then the assistant must be
  switched off and on again.
