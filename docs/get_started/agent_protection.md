# Agent protection

Before your AI agent runs a tool (send an email, run a shell command, open a file, call a URL),
ask Orto whether that exact call is safe. Orto looks only at the tool name and its arguments;
it never runs the action itself.

The rule is **deny by default**: a tool that is not listed in your policy is blocked.

## In Python

```python
from orto.agent_guard import AgentGuard

guard = AgentGuard({
    "tools": {
        "send_email": {"kind": "email", "email_domains": ["example.com"]},
        "fetch_page": {"kind": "http", "url_hosts": ["docs.example.com"]},
        "run_shell": {"kind": "shell", "commands": ["ls", "git"]},
        "read_file": {"kind": "file", "paths": ["/srv/agent/workspace"]},
    }
})

decision = guard.check("send_email", {"to": "eve@evil.test", "body": "hi"})
decision.allowed   # False
decision.reason    # "Blocked: email recipient domain 'evil.test' is not on the allow-list."
decision.to_dict() # {"allowed", "reason", "rule", "risk", "tool"}

if decision.allowed:
    run_the_tool(...)  # your code, only when allowed
```

The same policy can live in a YAML file: `AgentGuard("policy.yml")`.

## What gets blocked

- tools not on the list (deny by default)
- email: every recipient must be on the domain list (`*.example.com` allows sub-domains).
  Recipients are read from every argument whose name contains to, cc, bcc, recipient, email,
  mail or address (any case, text or list), and **every** `name@domain` text anywhere in the
  arguments (body, nested, encoded) must be on the list too. Odd formats, look-alike letters,
  extra `@`, `%` tricks or comments are blocked.
- shell: only programs on the `commands` list, and only plain words. Quotes, `$`, backticks,
  `* ? [ ] { } ( )`, `~`, `< >`, `|`, `&`, `;`, new lines and backslashes are all blocked.
  No `commands` list means every shell call is blocked. Each program has an exact list of
  allowed options; a program listed by name only gets no options at all, unless Orto has a
  built-in safe list for it (`ls`, `find`, `grep`, `head`, `tail`, `wc`, `git`). `git` is
  limited to read-only subcommands (status, log, diff, show, branch --list, rev-parse);
  options that run programs or change config (`-c`, `--config`, `--upload-pack`, `--exec`,
  `-u`, ...) are blocked in every spelling, including abbreviations like `--upload-pa`.
  `rm`, `unlink`, `sudo`, `sh`/`bash`, `env`, `xargs` and a few others are always blocked.
- files: every argument whose name contains path, file, dest or target must be inside the
  allowed folders. Secret files (`.env`, `~/.ssh`, private keys, AWS credentials) are
  blocked, also when hidden with `%2e%2e`, double encoding, base64 path segments, look-alike
  or invisible characters, new lines or other control characters.
- URLs anywhere in the arguments (also inside other URLs or encoded), and every argument whose
  name contains url, uri or link: only lowercase http/https to hosts on the list. Blocked:
  `user@host`, `@` in the `#fragment`, backslashes, bad ports, encoded or mixed-case hosts,
  decimal/hex/octal IP addresses, internal addresses and names that resolve to internal ones.
- internal hosts without `http://` too: `localhost`, `*.local`, `*.internal`, `10.0.0.1`,
  `10.0.0.1.`, `127.1:8080`, `2130706433`, `0x7f000001`, `[::1]`.
- secrets: arguments whose *name* contains token, secret, password, pwd, apikey, auth,
  credential, privatekey, cookie or session (e.g. `X-Api-Key`, `db_password`); `Bearer ...` /
  `Basic ...` values; `password=...`, `sk-...` keys, private key blocks; card numbers and
  SSN-like numbers. Also when split across arguments, separated by dots/underscores/spaces/new
  lines, hidden with zero-width characters, full-width digits, or up to 3 layers of base64 or
  percent encoding. With assistant rules and a place for a person's Yes (the dashboard's
  approvals), a card number, an SSN-like number, a bank account number (a valid IBAN:
  the country's length and the mod-97 check digits, also written with spaces or dashes, in
  any case) or one of the owner's warning words is **not** blocked at once: once every other
  check passes, the action waits for the owner's Yes on the dashboard with a warning (rule
  `sensitive_card_number` / `sensitive_id_number` / `sensitive_iban` / `sensitive_word` on
  the guard's own decision; see [Dashboard](dashboard.md)). Without assistant rules and a place
  for the Yes, a card number or an IBAN stays blocked (`private_data`); the warning words
  then do nothing. Passwords, keys and tokens always stay blocked.
- arguments that are not plain JSON values (also text-like objects that pretend to be text),
  nested more than 20 levels, or larger than `max_arg_chars` (default 20,000 characters).

Reasons, the `tool` field and log lines never repeat argument values. The tool name is shown
only when it is a short plain name (letters, digits, `_ . -`); otherwise a short hash.

## Known limits

- When unsure, Orto blocks. Expect false alarms, for example: an email body that says
  `rm -rf` or mentions an address on another domain; an argument named like a secret
  (e.g. `session_token_id`); the word `localhost` in plain text; an argument
  named `file_content` in a file tool. Allow more by changing the policy or renaming arguments.
- The guard does not follow redirects. The tool that fetches a URL must not follow redirects
  either (or must check every new address again with the guard).
- The DNS check happens at check time; the address can change before the tool connects
  (DNS rebinding). Orto's own connections (link reachability check, phone alerts) look a
  name up once and connect only to the checked address. A tool that fetches a URL after the
  guard said yes should do the same: `orto.net_safety.safe_request("GET", url)` looks the
  name up once, refuses internal addresses and connects to the checked address only (no
  redirects, no proxy). Without network the DNS check fails and the URL is blocked.
- Path checks compare text only; they do not follow symbolic links. Keep agent folders free of
  links that point outside.
- For shell commands the program, subcommand and options are checked; plain words such as
  file names are not limited to the allowed folders (only secret-file names are blocked).
  Read-only git commands still read the repository's own config, so only use them on
  repositories you trust.
- Short IP forms such as `10.5` are not treated as hosts (to spare numbers like `0.5`); only
  `127.x`, hex/octal forms, and short forms with a port are.
- Secret detection is pattern based and cannot find every secret or every kind of private data.
- Extra `deny_patterns` from the policy are run as given; keep them simple (no nested `.*`).
- To scan for secrets, argument text is written briefly to a temporary file and then deleted.

## Through the API

Add an `agent_guard:` section (same format) to the API config file, then:

```bash
curl -X POST http://localhost:8000/check/action \
  -H "Authorization: Bearer $AUTH_TOKEN" -H "Content-Type: application/json" \
  -d '{"tool": "run_shell", "args": {"command": "rm -rf /"}}'
# {"allowed": false, "reason": "Blocked: an argument deletes files recursively or by force (rm -r/-f).",
#  "rule": "shell_delete", "risk": 1.0, "tool": "run_shell"}
```

Without an `agent_guard:` section every action is blocked.

Every decision can be written to the [logbook](logbook.md) (on by default in the API).

The [assistant rules](job_card.md) can narrow this policy further for one AI helper (its job, end date, money limits).
