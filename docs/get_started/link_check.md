# Link check

AI assistants send links: in emails, chat answers, text messages, web requests. A bad link
can steal a password, run code or send a customer to a fake shop. Orto checks **every link
in an action's arguments before the action runs**, and says in plain words what is wrong.

Nothing leaves your server for this: no outside service, no download, no lookup. Orto never
opens a link.

## What Orto looks at

Every text in the arguments, at any depth: email bodies, the `url` of a web request, chat
and text messages, lists, and JSON written inside a text. Orto also finds links that are
written in a hidden or tricky way:

- without `http://` (`shop.example.com/orders`, `www.example.com`);
- with right-to-left tricks: a direction control (U+202E and others) inside or next to a
  link-like word, so `moc.lapyap` shows as `paypal.com`, is **blocked**;
- with hidden characters (zero-width spaces), full-width letters (`ｐａｙｐａｌ．ｃｏｍ`),
  odd dots (`。`), HTML entities (`&#106;avascript:`), percent-encoding
  (`https%3A%2F%2F...`), JSON escapes (`https:\/\/...`), tabs or line breaks inside;
- international names, written out (`xn--...`) or in other alphabets.

## What happens

| Found | Example (made up) | Result |
|---|---|---|
| Code instead of a website | `javascript:`, `vbscript:` | **Blocked** |
| A hidden page | `data:text/html,...` | **Blocked** |
| A file on a computer | `file:///C:/...` | **Blocked** |
| A real-looking name in front of `@` | `paypal.com@evil.example` | **Blocked** |
| A bare number address (IP) | `http://3627734734/`, `0xd8.0x3a.0xd6.0xce`, `[2001:db8::1]` | **Blocked** |
| Backslashes, an encoded or broken name | `https:\\evil.example`, `https://%70aypal.com` | **Blocked** |
| A look-alike of a well-known name or of a name on the assistant rules | `paypa1.com`, `payp4l.support`, `paypaI.com` (capital I), `rnicrosoft.com`, `pаypal.com` (Cyrillic а) | **Blocked** |
| Letters from two alphabets in one name | `аpple.com` | **Blocked** |
| A known name in front of another website (any ending) | `paypal.com.secure-login.example`, `paypal-login.xin` | **Blocked** |
| A link shortener | `bit.ly/...`, `tinyurl.com/...` | **Blocked** |
| A website on the bad-domain list | `evil.example` | **Blocked** |
| A link that shows one website but goes to another | `<a href="https://x.example">shop.example.com</a>` | **Blocked** |
| A bare number address with no path | `Login at 93.184.216.34`, `8.8/x` | **Waiting for you** |
| One letter away from a known name | `amazom.com` | **Waiting for you** |
| A known name with an unusual ending | `paypal.xyz`, `example.net` when the card says `example.com` | **Waiting for you** |
| An international name written out | `xn--mnchen-3ya.de` | **Waiting for you** |
| An unusual port, a file-like ending, a very long name | `https://x.example.org:8443/`, `https://invoice.zip/` | **Waiting for you** |

Links to the websites and email domains on the assistant rules skip the look-alike and "unsure"
checks (never the danger checks).

"Look-alikes" are compared with the website and email names on the assistant rules (or, without a
card, in the policy) and with a small built-in list of well-known brands (PayPal, Apple,
Google, Microsoft, Amazon, banks, parcel services, ...).

### Old rules files

An old rules file with `mode: trial` uses the same link rules as `mode: enforce`. (Logbook
rows from before Dec 7 may still read "Would block in trial mode: ..." or "Would wait for a
person in trial mode: ...".)

### Waiting for you

Orto asks you first about an unsure link: nothing happens until you say Yes or No (see
[Asks you first](ask_a_person.md)). A card that never asks you anything needs this line
(card syntax: keep it as written), or an unsure link is **blocked**:

```text
needs a person for unsure links
```

You see only "Action send_reply (it holds a link a person should check)", never the link or
the message.

### Without assistant rules

A policy without assistant rules blocks both: dangerous links and unsure links (there is no one Orto can
ask first).

## Only my links

The checks above catch tricks. A brand-new fake shop with an ordinary name has no tricks.
For that, add this line to assistant rules (the three ready-made cards on the dashboard have it):

```text
only my links
```

Then a link to any website that is **not on your trusted list** is blocked. Your trusted list
is the websites and email domains on the assistant rules, plus the websites you trust on the
dashboard (**Assistants & rules > Websites**). This works for links with and without
`https://`, and for web addresses the assistant wants to open.

For the assistant, such a link is simply **Blocked**. You, the owner, can then allow it once
or trust the website. A **look-alike** of one of your trusted websites or of a well-known one (like `paypa1.com`
or `paypa1-login.com`; a made-up name such as `examp1e.com` is only a look-alike once
`example.com` is on your trusted list) is blocked for good: no button, not even "Allow this once".

Every other blocked link shows on **Waiting for you** (and as a phone alert) with two choices:

- **Allow this once**: after "Are you sure?", that one message may go out. A second message
  with the same link needs a new Yes.
- **Always trust this website**: needs your PIN and a current code (no PIN: your password and a code), and starts after
  **24 hours**. Until then you can cancel it.
- **No, block**: the message stays blocked.

After you press Allow once (or Yes), a blocked answer that carried an approval id can be retried by the assistant: it asks again with the same action and that id. Make sure your assistant does not treat "Blocked" as final when an `approval_id` is present.

If the website is on your **blocked list**, Orto says so before you accept, and moves it from
blocked to trusted in the same step (never "trusted but still blocked").

Code links (`javascript:` and the like), look-alikes of well-known names and websites on the
bad-domain list stay blocked: you see the reason, never these two choices. Free email
services, link shorteners, whole hosting platforms and punycode names cannot be trusted as a
whole.

On the **Websites** page you edit both lists. Making things looser (trust a website, take one
off the blocked list) needs your PIN and a code (no PIN: your password and a code) and waits
24 hours, like raising a money limit. With the admin key, the API can start these two only
together with the dashboard owner's password (`owner_password`, Owner, Dec 7); the 24 hours
and the cancel stay. Making things stricter (remove a trusted website, block one) works right away. After a
password reset, changes that are still waiting start their 24 hours again.

Email addresses in a message are not links: replies to a customer's address still work. What
an assistant may send email to is set by the card's `may send email to` lines.

The website names Orto keeps for this are stored encrypted (sealed store `orto_trusted_sites.db`,
key file 0600). The server's own policy stays the ceiling: a website the policy's
`url_hosts` does not allow stays blocked, with no choice.

## The bad-domain list

Orto ships a local file `orto/agent_guard/bad_domains.txt` with a few **made-up** example
entries on endings that can never be real (`.example`, `.test`, `.invalid`). One name per
line; a name also covers all its sub-domains; `#` starts a note.

To add your own list:

1. Make a text file in the same format, for example `/etc/orto/my_bad_domains.txt`:

    ```text
    # names our security team reported
    fake-shop-login.com
    *.scam-site.net
    ```

2. Name it in the agent guard policy:

    ```yaml
    bad_domain_files: [/etc/orto/my_bad_domains.txt]
    ```

3. Restart Orto. A missing file or a broken line stops Orto from starting (with the line
   shown), so a typo never switches the list off quietly.

You can paste names from a list you trust. Orto never downloads one by itself.

## In the logbook

The logbook keeps **a keyed hash of the link, never the link itself**: the record's origin
reads like `link #3fa2c81b90de`. The same link always gets the same code, so you can see
when one link keeps coming back. The reason is always one of Orto's fixed plain sentences.

On the dashboard, **Logbook > Links** lists every link Orto blocked or held for you, with
the words "Link blocked" or "Link waits for you" (older rows may read "Link would be
blocked (trial)").

## Limits

- The checks are rules, not a list of every bad site on the internet: a brand-new phishing
  site with an ordinary name and no tricks passes, unless it is on your bad-domain list or
  the card has `only my links`.
- Website names are compared with a simple offline rule for endings like `co.uk` (no public
  suffix list).
- A link that only appears after base64 decoding is not looked for.
- A 4-part number next to a version word (`version 1.2.3.4`) is not read as an address, and
  neither are 3-part numbers without `http://` (`10.0.0/admin`) or prices and amounts per
  unit (`4.99/each`, `3.5/kg`).
- More than 512 KB of text in one action is not scanned: it is blocked as too large.
