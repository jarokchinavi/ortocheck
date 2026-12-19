# Logbook

Orto can write down every decision it makes, so you can later see what was allowed or
blocked and why. Each decision is one record in the logbook:

| field | meaning |
| --- | --- |
| `ts` | time (UTC) |
| `check` | which check: `agent_action`, `money_action` (an action that moves money), `scan_prompt`, `analyze_prompt`, `scan_output`, `analyze_output`, `approval`, `money_limit`, `store` |
| `allowed` | ALLOWED (`true`) or BLOCKED (`false`) |
| `reason`, `rule`, `risk` | the plain reason, the rule that decided, risk score 0..1 |
| `request_id` | the id the API also sends back in the `X-Request-ID` header |
| `subject` | tool name (only for tools on your allow-list, otherwise `unknown tool #<hash>`), or number of scanners |
| `content_len`, `content_hash` | length and keyed hash of the checked text |
| `helper_id`, `job_id` | the AI helper and its job, from its [assistant rules](job_card.md) (empty without a card) |
| `data_origin` | reserved for later, empty for now |

Changes you make on the dashboard are written too, with a plain name in the "What" column
and one of these labels: **Waiting** (a switch-off you asked for that starts after 24 hours,
a trusted email address that is not active yet, or a message that waits because of one of
your warning words) and **Done** (a product switched on, switched off, a switch-off
cancelled, a warning word added, switched on or deleted, a trusted address removed). The
"What" column shows names such as Link check, Sensitive-data warning, Warning words and
Trusted recipients, and for a warning word the word itself, never the message.

**No prompt, answer or argument text is stored.** Only its length and a keyed hash, so you
can see that two records were about the same text without being able to read it. Reasons
are stored as text only when they are one of Orto's own fixed reasons; any other reason
becomes `custom reason #<hash>`.

## Nobody can quietly change it

Every record carries a keyed hash of its own fields and of the record before it (a chain).
Next to the database, a small anchor file (`<path>.anchor`) holds the number and hash of the
newest record, signed with the key. Changing, inserting or deleting a record, deleting the
newest records, or putting back an older copy of the database all break the check:

```bash
python -m orto.audit --path ./orto_audit.db verify
# OK: 1520 records, chain intact.
# Head: 1520:9f2c...  (copy this somewhere else; check later with --expect-head)
# or: BROKEN at record 3: record was changed (2 records checked).
```

Copy the `Head:` line somewhere else now and then (a ticket, an email to yourself). Later,
`verify --expect-head <that line>` checks that this record is still in the logbook.

The key lives in a separate file (`<path>.key`, created readable only by its owner; `verify`
warns when other users can read it). Back it up and keep it safe. Orto never makes a new key
for a logbook that already exists: if the key is missing it says `key missing` and stops.

**What it cannot catch:** anyone who can put back an older copy of *all three* files
together (database, key and anchor), or who has the key and rewrites everything. Only a head
you copied somewhere else (`--expect-head`) catches that. Deleting the whole logbook is
visible only as missing files.

## Reading it

```bash
python -m orto.audit --path ./orto_audit.db list --blocked --check agent_action \
    --since 2026-12-01T00:00:00Z --limit 20
```

Through the API (needs the same token as the other endpoints):

```bash
curl -H "Authorization: Bearer $AUTH_TOKEN" \
  "http://localhost:8000/audit?allowed=false&check=scan_prompt&since=2026-12-01T00:00:00Z&limit=50"
```

Newest records come first; `limit` is 1 to 1000 (default 100).

## Turning it on

The API keeps a logbook by default (`./orto_audit.db`). Change it in the config file:

```yaml
audit:
  enabled: true            # false turns it off
  path: ./orto_audit.db
  retention_days: 90       # ordinary "allowed" records are removed after this
  important_days: 365      # blocked, waiting, Yes/No answers, money, limit changes
  # key_path: /secure/place/orto_audit.key
```

In Python it is off unless you give one:

```python
from orto.agent_guard import AgentGuard

guard = AgentGuard("policy.yml", audit={"path": "./orto_audit.db", "retention_days": 90})
guard.check("send_email", {"to": "eve@evil.test"}, request_id="job-42")
```

## Good to know

- Writing the logbook never changes a decision. If writing fails (full disk, locked file),
  the check gives its normal answer and the error `Audit log write failed` is logged.
- How long records are kept (cleaned once a day and at start):
  - **1 year** (`important_days`): important records: everything blocked, actions waiting
    for you, your Yes or No, questions to you that ran out (no answer counts as No), every money action, every
    limit change (`limit_...`), old "would block/wait" rows from trial mode before Dec 7, and
    store resets
    (`store_reset`, `store_created`).
  - **90 days** (`retention_days`): ordinary "allowed" records.
  Signed markers are kept where records were removed (a checkpoint at the start and a
  sealed "gap" marker between kept records), so the rest of the chain still verifies.
  Run it by hand with `python -m orto.audit cleanup --days 90 --important-days 365`.
- **Cleanup never hides tampering.** Before it removes anything, cleanup checks every
  record it is about to remove and the links around it. If anyone changed a record
  (for example made it look older or less important), inserted one or deleted one,
  cleanup removes **nothing**, logs an error, and `verify` keeps showing the problem.
  Records about stores (`store_created`, `store_reset`) are never removed.
- **A clock that jumps ahead does not remove records early**: cleanup treats "now" as at
  most one day after the newest record.
- **Monthly summary.** Before anything is removed, Orto writes a sealed summary of every
  finished month: how many records there were, per helper, check, rule and
  allowed/blocked. Summaries are chained and signed with the logbook key and are **never
  removed**. Read and check them with `python -m orto.audit summary` (or
  `--month 2026-11`, `--json`); `verify` checks them too. A changed or deleted summary
  shows as BROKEN, also when every summary and its marker are deleted, because the anchor
  file covers the newest summary. If cleanup removes records of a month that is not over
  yet (a `retention_days` shorter than a month), it first seals their counts, so the
  month's summary still counts every record.
- The logbook also remembers which stores Orto has made (approvals, money limits, money
  totals, customer sessions, page logins), each store's own id and how many changes it
  has seen. This list is covered by the anchor file too. See "Starting a store fresh" in
  [Asks you first](ask_a_person.md).
- Storage is a single SQLite file from the Python standard library, behind a small
  interface (`write`, `query`, `verify`, `cleanup`), so another store can be added later.
