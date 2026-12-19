"""Command line: python -m orto.audit [--path FILE] verify | list [filters] |
cleanup [--days N] [--important-days N] | summary [--month YYYY-MM] [--json] |
verify-report FILE (a proof report or receipt: JSON, HTML or the monthly email's block)"""

from __future__ import annotations

import argparse
import json
import sys

from .log import AuditLog


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m orto.audit", description="Orto logbook")
    parser.add_argument("--path", default="./orto_audit.db", help="logbook file")
    parser.add_argument("--key-path", default=None, help="key file (default: <path>.key)")
    sub = parser.add_subparsers(dest="command", required=True)
    verifier = sub.add_parser("verify", help="check that no record was changed or removed")
    verifier.add_argument("--expect-head", help="a head copied earlier; must still be in the chain")
    lister = sub.add_parser("list", help="show the latest records")
    choice = lister.add_mutually_exclusive_group()
    choice.add_argument("--allowed", action="store_true", help="only ALLOWED")
    choice.add_argument("--blocked", action="store_true", help="only BLOCKED")
    lister.add_argument("--check", help="check name, e.g. agent_action or scan_prompt")
    lister.add_argument("--since", help="ISO time, e.g. 2026-12-01T00:00:00Z")
    lister.add_argument("--until", help="ISO time")
    lister.add_argument("--limit", type=int, default=20)
    lister.add_argument("--json", action="store_true", help="one JSON object per line")
    cleaner = sub.add_parser("cleanup", help="remove old records (chain stays verifiable)")
    cleaner.add_argument("--days", type=int, default=90, help="ordinary 'allowed' records")
    cleaner.add_argument(
        "--important-days",
        type=int,
        default=365,
        help="blocked, waiting, a person's answers, money, limit changes, store resets",
    )
    summary = sub.add_parser("summary", help="show and check the sealed monthly summaries")
    summary.add_argument("--month", help="one month, e.g. 2026-11")
    summary.add_argument("--json", action="store_true", help="one JSON object per line")
    checker = sub.add_parser(
        "verify-report",
        help="check a proof report or receipt file (needs only this Orto's key file)",
    )
    checker.add_argument("file", help="the .json or .html file, or a saved monthly email")
    args = parser.parse_args(argv)

    if args.command == "verify-report":
        return _verify_report(args.file, args.key_path or args.path + ".key")

    try:
        log = AuditLog(args.path, retention_days=None, key_path=args.key_path, create=False)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.command == "verify":
        result = log.verify(args.expect_head)
        for warning in result["warnings"]:
            print(f"WARNING: {warning}")
        if result["ok"]:
            print(f"OK: {result['checked']} records, chain intact.")
            print(
                f"Head: {result['head']}  (copy this somewhere else; check later with --expect-head)"
            )
            return 0
        where = result["first_broken_seq"]
        print(
            f"BROKEN at record {where if where is not None else '?'}: {result['problem']} "
            f"({result['checked']} records checked)."
        )
        return 1

    if args.command == "cleanup":
        removed = log.cleanup(args.days, args.important_days)
        print(
            f"Removed {removed} records (ordinary records older than {args.days} days, "
            f"important ones older than {max(args.days, args.important_days)} days)."
        )
        return 0

    if args.command == "summary":
        check = log.verify_summaries()
        rows = log.summaries(args.month)
        for row in rows:
            if args.json:
                print(json.dumps(row))
                continue
            print(f"{row['month']}: {row['total']} records")
            for c in row["counts"]:
                verdict = "ALLOWED" if c["allowed"] else "BLOCKED"
                print(
                    f"    {c['count']:>7}  {verdict:<7} {c['check']:<14} "
                    f"assistant={c['helper_id'] or '-'} rule={c['rule']}"
                )
        if not check["ok"]:
            print(f"BROKEN: {check['problem']}")
            return 1
        print(f"OK: {check['checked']} monthly summaries, all sealed and unchanged.")
        return 0

    allowed = True if args.allowed else False if args.blocked else None
    try:
        rows = log.query(allowed, args.check, args.since, args.until, args.limit)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for row in rows:
        if args.json:
            print(json.dumps(row))
        else:
            verdict = "ALLOWED" if row["allowed"] else "BLOCKED"
            print(
                f"{row['seq']:>6}  {row['ts']}  {row['check']:<14} {verdict:<7} "
                f"risk={row['risk']:.2f} rule={row['rule']} {row['subject']}  {row['reason']}"
            )
    return 0


def _verify_report(path: str, key_path: str) -> int:
    from .proof import summary_lines, verify_file

    try:
        result = verify_file(path, key_path)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not result["ok"]:
        print(f"NOT OK: {result['problem']}")
        return 1
    doc = result["doc"]
    print(f"OK: sealed by this Orto (install {doc['install']}) and not changed.")
    for line in summary_lines(doc):
        print("    " + line)
    print(f"    Seal: {doc['seal']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
