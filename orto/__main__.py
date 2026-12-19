"""Command line: python -m orto reset-store <name> --yes-i-am-sure [--dir DIR] [--audit FILE]

<name>: accounts, approvals, limits, money, sessions or logins (or the path of a store's .db file).
Never the logbook itself; a path must be a store the logbook knows or carry a store's tag.
Resets one store on purpose: writes a logbook record (store_reset), then removes the
store's files; the next start creates a new, empty store. Stop Orto first.
"""

from __future__ import annotations

import argparse
import os
import sys

from orto.audit import AuditLog
from orto.job_card.stores import STORES, check_target, reset_store, resolve, store_files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m orto", description="Orto tools")
    sub = parser.add_subparsers(dest="command", required=True)
    reset = sub.add_parser(
        "reset-store",
        help="start one store fresh, on purpose (written to the logbook)",
        description="Stores: " + ", ".join(f"{n} ({f})" for n, f in sorted(STORES.items())),
    )
    reset.add_argument("name", help="store name or the path of its .db file")
    reset.add_argument("--dir", default=None, help="folder of the stores (default: the logbook's)")
    reset.add_argument("--audit", default="./orto_audit.db", help="logbook file")
    reset.add_argument("--yes-i-am-sure", action="store_true", help="really reset it")
    reset.add_argument(
        "--no-logbook", action="store_true", help="there is no logbook: only remove the files"
    )
    args = parser.parse_args(argv)

    directory = args.dir or os.path.dirname(os.path.abspath(args.audit))
    try:
        name, db_path = resolve(args.name, directory)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    files = store_files(db_path)
    audit = None
    if not args.no_logbook:
        try:
            audit = AuditLog(args.audit, retention_days=None, create=False)
        except (OSError, ValueError) as exc:
            print(
                f"error: the logbook cannot be opened ({exc}). A reset is written to the "
                "logbook; give --audit FILE, or --no-logbook if you run Orto without one.",
                file=sys.stderr,
            )
            return 2
    try:
        check_target(db_path, audit, os.path.abspath(args.audit))
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not args.yes_i_am_sure:
        print(f"This would reset the {name} store ({db_path}) and remove:")
        for path in files or ["(no files found)"]:
            print(f"    {path}")
        print("Everything in it is lost. Stop Orto first, then add --yes-i-am-sure.")
        return 2
    try:
        removed = reset_store(db_path, audit, name)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    for path in removed:
        print(f"removed {path}")
    where = "written to the logbook" if audit is not None else "no logbook: nothing written"
    print(f"Reset the {name} store ({where}). The next start creates a new, empty one.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
