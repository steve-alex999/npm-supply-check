"""Pick the evaluation set: most-starred public repos from a GitHub search for "supabase" (TypeScript and
JavaScript, 150 each), minus forks, archived repos and the supabase / supabase-community organizations, keeping
only repos whose root package.json depends on @supabase/supabase-js or @supabase/ssr.

Usage: python eval/select_repos.py OUT.txt   (needs an authenticated `gh`)
"""

import base64
import json
import subprocess
import sys

EXCLUDED_OWNERS = {"supabase", "supabase-community"}


def gh_json(*args):
    return json.loads(subprocess.run(["gh", *args], capture_output=True, text=True, check=True).stdout)


def main(out: str) -> None:
    rows = {}
    for lang in ("TypeScript", "JavaScript"):
        for r in gh_json("search", "repos", "supabase", "--language", lang, "--sort", "stars", "--limit", "150",
                         "--json", "fullName,stargazersCount,isArchived,isFork"):
            rows[r["fullName"]] = r
    cands = sorted(
        (r for r in rows.values()
         if not r["isArchived"] and not r["isFork"] and r["fullName"].split("/")[0].lower() not in EXCLUDED_OWNERS),
        key=lambda r: -r["stargazersCount"],
    )
    keep = []
    for r in cands:
        p = subprocess.run(["gh", "api", f"repos/{r['fullName']}/contents/package.json", "--jq", ".content"],
                           capture_output=True, text=True)
        if p.returncode:
            continue
        try:
            pj = json.loads(base64.b64decode(p.stdout))
        except ValueError:
            continue
        deps = {**(pj.get("dependencies") or {}), **(pj.get("devDependencies") or {})}
        if "@supabase/supabase-js" in deps or "@supabase/ssr" in deps:
            keep.append(r["fullName"])
    with open(out, "w") as f:
        f.write("\n".join(keep) + "\n")
    print(f"{len(rows)} search results, {len(cands)} after exclusions, {len(keep)} use supabase-js or ssr")


if __name__ == "__main__":
    main(sys.argv[1])
