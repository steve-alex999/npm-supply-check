"""Clone each repo sparsely (top-level files, .github/ and package.json files only; nothing is installed or run),
run every check, and write per-repo results plus totals.

Usage: python eval/run.py REPOS.txt CLONE_DIR RAW_OUT.json SUMMARY_OUT.json

RAW_OUT names repositories next to their results; keep it private (see README, "Results"). SUMMARY_OUT has totals only.
"""

import json
import os
import subprocess
import sys
from collections import Counter

from supplycheck.checks import ALL_IDS, run_all
from supplycheck.repo import load

SPARSE = "/*\n!/*/\n/.github/\npackage.json\n!node_modules/\n"


def clone(name: str, dest: str) -> bool:
    if os.path.isdir(os.path.join(dest, ".git")):
        return True
    env = {**os.environ, "GIT_LFS_SKIP_SMUDGE": "1", "GIT_TERMINAL_PROMPT": "0"}
    url = f"https://github.com/{name}.git"
    steps = [
        ["git", "clone", "--quiet", "--depth", "1", "--filter=blob:none", "--no-checkout", url, dest],
        ["git", "-C", dest, "sparse-checkout", "set", "--no-cone", "--stdin"],
        ["git", "-C", dest, "checkout", "--quiet"],
    ]
    for cmd in steps:
        stdin = SPARSE if "--stdin" in cmd else None
        if subprocess.run(cmd, input=stdin, text=True, capture_output=True, env=env, timeout=600).returncode:
            return False
    return True


def main(repos_file, clone_dir, raw_out, summary_out):
    names = [l.strip() for l in open(repos_file) if l.strip()]
    raw, counts, failed_clone = {}, {i: Counter() for i in ALL_IDS}, []
    for i, name in enumerate(names, 1):
        dest = os.path.join(clone_dir, name.replace("/", "__"))
        if not clone(name, dest):
            failed_clone.append(name)
            continue
        results = run_all(load(dest))
        raw[name] = {r.id: r.as_dict() for r in results}
        for r in results:
            counts[r.id][r.status] += 1
        print(f"[{i}/{len(names)}] {name}", file=sys.stderr)
    json.dump(raw, open(raw_out, "w"), indent=1)
    all_pass_applicable = sum(
        1 for res in raw.values() if all(r["status"] in {"pass", "n/a"} for r in res.values())
    )
    summary = {
        "repos_listed": len(names),
        "repos_scanned": len(raw),
        "clone_failures": len(failed_clone),
        "repos_passing_every_applicable_check": all_pass_applicable,
        "by_check": {i: dict(counts[i]) for i in ALL_IDS},
    }
    json.dump(summary, open(summary_out, "w"), indent=1)
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main(*sys.argv[1:5])
