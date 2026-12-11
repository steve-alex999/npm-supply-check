"""Command line: npm-supply-check [PATH] [--json] [--ignore ID ...] [--warn-only]."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .checks import ALL_IDS, FAIL, NA, PASS, WARN, run_all
from .repo import load

LABEL = {PASS: "PASS", FAIL: "FAIL", WARN: "WARN", NA: "n/a "}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="npm-supply-check",
        description="Check a JavaScript repo against the npm supply chain checklist in Supabase's blog post "
        "(https://supabase.com/blog/protecting-your-supabase-projects-from-npm-supply-chain-attacks). "
        "Reads files only: it never installs packages, runs repo code or uses the network.",
    )
    ap.add_argument("path", nargs="?", default=".", help="repository root (default: current directory)")
    ap.add_argument("--json", action="store_true", help="print JSON instead of text")
    ap.add_argument("--ignore", action="append", default=[], metavar="ID", choices=ALL_IDS,
                    help="do not fail on this check (repeatable)")
    ap.add_argument("--min-release-age-days", type=float, default=3,
                    help="smallest release-age quarantine that passes (default 3; the post's agent prompt uses 7)")
    ap.add_argument("--sensitive", action="append", default=[], metavar="PKG",
                    help="treat PKG as security-sensitive for the pinning check (a trailing / matches a scope)")
    ap.add_argument("--warn-only", action="store_true", help="always exit 0")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = ap.parse_args(argv)

    repo = load(args.path)
    results = run_all(repo, args.min_release_age_days, set(args.sensitive))
    mgr, how = repo.manager
    blocking = [r for r in results if r.status == FAIL and r.id not in args.ignore]

    if args.json:
        print(json.dumps({
            "version": __version__,
            "path": str(repo.root),
            "package_manager": {"name": mgr, "from": how, "field": repo.package_manager_field},
            "results": [r.as_dict() for r in results],
            "blocking_failures": [r.id for r in blocking],
        }, indent=2))
    else:
        print(f"npm-supply-check {__version__}: {repo.root}")
        print(f"package manager: {mgr} (from {how})\n")
        for r in results:
            ignored = " (ignored)" if r.id in args.ignore and r.status == FAIL else ""
            where = f"  [{', '.join(r.where[:3])}{', ...' if len(r.where) > 3 else ''}]" if r.where else ""
            print(f"{LABEL[r.status]}  {r.item:>2}  {r.id:<20} {r.detail}{ignored}{where}")
            for f in r.findings[:10]:
                print(f"{'':30}- {f}")
            if len(r.findings) > 10:
                print(f"{'':30}- ... and {len(r.findings) - 10} more (see --json)")
        counts = {s: sum(r.status == s for r in results) for s in (PASS, FAIL, WARN, NA)}
        print(f"\n{counts[PASS]} passed, {counts[FAIL]} failed, {counts[WARN]} warnings, {counts[NA]} not applicable")

    if args.warn_only:
        return 0
    return 1 if blocking else 0


if __name__ == "__main__":
    sys.exit(main())
