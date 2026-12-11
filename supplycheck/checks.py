"""The checks. Each one reads config already loaded by repo.load() and returns a Result.

The checklist comes from Supabase's post "Protecting your Supabase projects from npm supply chain attacks"
(Katerina Skroumpelou, May 26, 2026):
https://supabase.com/blog/protecting-your-supabase-projects-from-npm-supply-chain-attacks
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from fnmatch import fnmatch

from .repo import LOCKFILES, Repo, line_of, read_text, safe_json, safe_yaml

PASS, FAIL, WARN, NA = "pass", "fail", "warn", "n/a"


@dataclass
class Result:
    id: str
    item: int  # number in the post's checklist (README lists them)
    status: str
    detail: str
    where: list[str] = field(default_factory=list)  # "file:line" or "file"
    findings: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "id": self.id,
            "item": self.item,
            "status": self.status,
            "detail": self.detail,
            "where": self.where,
            "findings": self.findings,
        }


def at(file: str | None, text: str | None = None, needle: str | None = None) -> list[str]:
    if not file:
        return []
    ln = line_of(text, needle) if needle else None
    return [f"{file}:{ln}" if ln else file]


def no_package_json(id_: str, item: int) -> Result:
    return Result(id_, item, NA, "no package.json at the repo root")


# ---------------------------------------------------------------------------------------------
# 1. Release-age quarantine
# ---------------------------------------------------------------------------------------------
_DUR = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*(ms|s|m|h|d|w)?\s*$")
_UNIT_DAYS = {"ms": 1 / 86_400_000, "s": 1 / 86_400, "m": 1 / 1440, "h": 1 / 24, "d": 1, "w": 7}


def _days(value, default_unit: str) -> float | None:
    m = _DUR.match(str(value))
    if not m:
        return None
    return float(m.group(1)) * _UNIT_DAYS[m.group(2) or default_unit]


def check_release_age(r: Repo, min_days: float) -> Result:
    id_, item = "release-age", 1
    if r.package_json is None:
        return no_package_json(id_, item)
    mgr, _ = r.manager
    value = where_file = text = needle = None
    unit = "d"
    note = ""
    if mgr == "pnpm":
        value, where_file = r.pnpm_setting("minimumReleaseAge")
        text, needle, unit = (r.pnpm_ws_text if where_file == "pnpm-workspace.yaml" else r.package_json_text), "minimumReleaseAge", "m"
        if value is None and "minimum-release-age" in r.npmrc:
            value, where_file, text, needle = r.npmrc["minimum-release-age"], ".npmrc", r.npmrc_text, "minimum-release-age"
        if value is None and (r.manager_major or 0) >= 11:
            value, note = 1440, " (pnpm 11 default of 24 hours; not set explicitly)"
    elif mgr == "npm":
        if "min-release-age" in r.npmrc:
            value, where_file, text, needle = r.npmrc["min-release-age"], ".npmrc", r.npmrc_text, "min-release-age"
    elif mgr == "yarn":
        if not r.yarn_berry:
            return Result(id_, item, FAIL, "Yarn 1 has no release-age setting; the post says to upgrade the package manager")
        if r.yarnrc_yml and "npmMinimalAgeGate" in r.yarnrc_yml:
            value, where_file, text, needle = r.yarnrc_yml["npmMinimalAgeGate"], ".yarnrc.yml", r.yarnrc_yml_text, "npmMinimalAgeGate"
            unit = "m"
            if re.fullmatch(r"\s*\d+(\.\d+)?\s*", str(value)):
                note = " (bare number read as minutes)"
    elif mgr == "bun":
        inst = (r.bunfig or {}).get("install", {})
        if isinstance(inst, dict) and "minimumReleaseAge" in inst:
            value, where_file, text, needle, unit = inst["minimumReleaseAge"], "bunfig.toml", r.bunfig_text, "minimumReleaseAge", "s"

    if value is None:
        return Result(id_, item, FAIL, f"no release-age quarantine set for {mgr}")
    days = _days(value, unit)
    if days is None:
        return Result(id_, item, WARN, f"release age set to {value!r}, which this tool cannot read", at(where_file, text, needle))
    status = PASS if days >= min_days else FAIL
    return Result(
        id_, item, status,
        f"quarantine {days:g} day{'' if days == 1 else 's'}{note}; this check asks for at least {min_days:g} days",
        at(where_file, text, needle),
    )


# ---------------------------------------------------------------------------------------------
# 2. Lifecycle (install) scripts blocked by default
# ---------------------------------------------------------------------------------------------
def _truthy(v) -> bool:
    return str(v).strip().lower() in {"true", "1", "yes"}


def check_install_scripts(r: Repo) -> Result:
    id_, item = "install-scripts", 2
    if r.package_json is None:
        return no_package_json(id_, item)
    mgr, _ = r.manager
    if _truthy(r.npmrc.get("ignore-scripts", "")):
        return Result(id_, item, PASS, "ignore-scripts=true", at(".npmrc", r.npmrc_text, "ignore-scripts"))
    if mgr == "pnpm":
        danger, f = r.pnpm_setting("dangerouslyAllowAllBuilds")
        if _truthy(danger):
            return Result(id_, item, FAIL, "dangerouslyAllowAllBuilds is true: every dependency may run install scripts",
                          at(f, r.pnpm_ws_text if f == "pnpm-workspace.yaml" else r.package_json_text, "dangerouslyAllowAllBuilds"))
        for key in ("allowBuilds", "onlyBuiltDependencies"):
            v, f = r.pnpm_setting(key)
            if v is not None:
                n = len(v) if isinstance(v, (list, dict)) else "?"
                return Result(id_, item, PASS, f"explicit {key} list ({n} entries)",
                              at(f, r.pnpm_ws_text if f == "pnpm-workspace.yaml" else r.package_json_text, key))
        return Result(id_, item, WARN, "no explicit allowBuilds list; pnpm 10+ blocks dependency builds by default, "
                      "but the post asks for an explicit list")
    if mgr == "yarn":
        if r.yarn_berry:
            v = (r.yarnrc_yml or {}).get("enableScripts")
            if v is None:
                return Result(id_, item, WARN, "enableScripts not set in .yarnrc.yml; set it to false explicitly")
            st = FAIL if _truthy(v) else PASS
            return Result(id_, item, st, f"enableScripts: {v}", at(".yarnrc.yml", r.yarnrc_yml_text, "enableScripts"))
        if _truthy(r.yarnrc_classic.get("ignore-scripts", "")):
            return Result(id_, item, PASS, "ignore-scripts true in .yarnrc", [".yarnrc"])
        return Result(id_, item, FAIL, "Yarn 1 runs dependency install scripts; set ignore-scripts")
    if mgr == "bun":
        inst = (r.bunfig or {}).get("install", {})
        trusted = (r.package_json or {}).get("trustedDependencies") or []
        detail = "bun runs dependency install scripts only for trustedDependencies"
        if trusted:
            detail += f" ({len(trusted)} trusted: {', '.join(map(str, trusted[:5]))})"
        return Result(id_, item, PASS, detail, at("package.json", r.package_json_text, "trustedDependencies") if trusted else [])
    return Result(id_, item, FAIL, "npm runs dependency install scripts; set ignore-scripts=true in .npmrc")


# ---------------------------------------------------------------------------------------------
# 3. Non-registry (git, tarball, file) transitive dependencies blocked
# ---------------------------------------------------------------------------------------------
NPM_ALLOW_KEYS = ("allow-git", "allow-remote", "allow-file", "allow-directory")


def check_exotic_deps(r: Repo) -> Result:
    id_, item = "exotic-deps", 3
    if r.package_json is None:
        return no_package_json(id_, item)
    mgr, _ = r.manager
    if mgr == "pnpm":
        v, f = r.pnpm_setting("blockExoticSubdeps")
        if v is not None:
            st = PASS if _truthy(v) else FAIL
            return Result(id_, item, st, f"blockExoticSubdeps: {v}",
                          at(f, r.pnpm_ws_text if f == "pnpm-workspace.yaml" else r.package_json_text, "blockExoticSubdeps"))
        if (r.manager_major or 0) >= 11:
            return Result(id_, item, PASS, "pnpm 11 blocks exotic subdependencies by default")
        return Result(id_, item, FAIL, "blockExoticSubdeps not set and pnpm 11+ not pinned in packageManager")
    if mgr == "npm":
        missing = [k for k in NPM_ALLOW_KEYS if r.npmrc.get(k) != "root"]
        if not missing:
            return Result(id_, item, PASS, "allow-git/remote/file/directory all set to root", at(".npmrc"))
        return Result(id_, item, FAIL, "not set to root in .npmrc: " + ", ".join(missing))
    if mgr == "yarn" and r.yarn_berry:
        if r.yarnrc_yml and "approvedGitRepositories" in r.yarnrc_yml:
            return Result(id_, item, PASS, "approvedGitRepositories allowlist set",
                          at(".yarnrc.yml", r.yarnrc_yml_text, "approvedGitRepositories"))
        return Result(id_, item, FAIL, "no approvedGitRepositories allowlist in .yarnrc.yml")
    return Result(id_, item, NA, f"the post lists no setting for {mgr if mgr != 'yarn' else 'Yarn 1'}")


# ---------------------------------------------------------------------------------------------
# 4. packageManager pinned to an exact version plus hash
# ---------------------------------------------------------------------------------------------
PM_PINNED = re.compile(r"^(npm|pnpm|yarn|bun)@\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?\+sha(224|256|384|512)\.[0-9a-fA-F]+$")


def check_package_manager_pin(r: Repo) -> Result:
    id_, item = "package-manager-pin", 4
    if r.package_json is None:
        return no_package_json(id_, item)
    pm = r.package_manager_field
    where = at("package.json", r.package_json_text, '"packageManager"')
    if not pm:
        return Result(id_, item, FAIL, "no packageManager field in package.json")
    if PM_PINNED.match(pm):
        return Result(id_, item, PASS, "exact version with hash", where)
    if "+sha" in pm:
        return Result(id_, item, FAIL, f"{pm.split('+')[0]} has a hash but not an exact version", where)
    return Result(id_, item, FAIL, f"{pm} has no hash", where)


# ---------------------------------------------------------------------------------------------
# 5a. Lockfile committed
# ---------------------------------------------------------------------------------------------
def _ignored(name: str, gitignore: str | None) -> bool:
    if not gitignore:
        return False
    hit = False
    for raw in gitignore.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        neg = line.startswith("!")
        pat = line[1:] if neg else line
        pat = pat.lstrip("/")
        if fnmatch(name, pat) or pat in {f"**/{name}", name}:
            hit = not neg
    return hit


def check_lockfile_committed(r: Repo) -> Result:
    id_, item = "lockfile-committed", 5
    if r.package_json is None:
        return no_package_json(id_, item)
    if not r.lockfiles:
        return Result(id_, item, FAIL, "no lockfile at the repo root")
    ignored = [lf for lf in r.lockfiles if _ignored(lf, r.gitignore_text)]
    if ignored:
        return Result(id_, item, FAIL, ".gitignore excludes " + ", ".join(ignored),
                      at(".gitignore", r.gitignore_text, ignored[0]))
    detail = "lockfile present: " + ", ".join(r.lockfiles)
    if len({LOCKFILES[lf] for lf in r.lockfiles}) > 1:
        return Result(id_, item, WARN, detail + " (more than one package manager's lockfile)", r.lockfiles)
    return Result(id_, item, PASS, detail, r.lockfiles)


# ---------------------------------------------------------------------------------------------
# Workflow helpers
# ---------------------------------------------------------------------------------------------
def iter_steps(r: Repo):
    """Yield (workflow, step dict) for workflow jobs and composite actions."""
    for wf in r.workflows:
        d = wf.data
        if not isinstance(d, dict):
            continue
        jobs = d.get("jobs")
        if isinstance(jobs, dict):
            for job in jobs.values():
                if isinstance(job, dict) and isinstance(job.get("steps"), list):
                    for s in job["steps"]:
                        if isinstance(s, dict):
                            yield wf, s
        runs = d.get("runs")
        if isinstance(runs, dict) and isinstance(runs.get("steps"), list):
            for s in runs["steps"]:
                if isinstance(s, dict):
                    yield wf, s


def iter_uses(r: Repo):
    """Yield (workflow, uses string) for steps and reusable-workflow jobs."""
    for wf, s in iter_steps(r):
        if isinstance(s.get("uses"), str):
            yield wf, s["uses"]
    for wf in r.workflows:
        jobs = wf.data.get("jobs") if isinstance(wf.data, dict) else None
        if isinstance(jobs, dict):
            for job in jobs.values():
                if isinstance(job, dict) and isinstance(job.get("uses"), str):
                    yield wf, job["uses"]


_SPLIT = re.compile(r"\n|&&|\|\||;|\|")


def run_commands(step: dict) -> list[str]:
    run = step.get("run")
    if not isinstance(run, str):
        return []
    run = run.replace("\\\n", " ")
    return [c.strip() for c in _SPLIT.split(run) if c.strip()]


def classify_install(cmd: str, r: Repo) -> tuple[str, str] | None:
    """None if cmd is not a project install. Else (status, explanation)."""
    toks = cmd.split()
    while toks and (re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", toks[0]) or toks[0] in {"sudo", "corepack", "time", "exec"}):
        toks = toks[1:]
    if not toks or toks[0] not in {"npm", "pnpm", "yarn", "bun"}:
        return None
    tool, rest = toks[0], toks[1:]
    flags = {t for t in rest if t.startswith("-")}
    sub = next((t for t in rest if not t.startswith("-")), None)
    glob = bool(flags & {"-g", "--global"}) or sub == "global"
    if tool == "npm":
        if sub in {"ci", "clean-install"}:
            return PASS, "npm ci"
        if sub in {"install", "i", "in", "ins", "inst", "insta", "instal", "isnt", "isntall", "add"} and not glob:
            return FAIL, "npm install (use npm ci)"
        return None
    if tool == "pnpm":
        if sub in {"install", "i"}:
            if "--no-frozen-lockfile" in flags:
                return FAIL, "pnpm install --no-frozen-lockfile"
            if "--frozen-lockfile" in flags:
                return PASS, "pnpm install --frozen-lockfile"
            return PASS, "pnpm install (pnpm uses --frozen-lockfile by default in CI)"
        if sub == "add" and not glob:
            return FAIL, "pnpm add in CI changes the lockfile"
        return None
    if tool == "yarn":
        if sub in {None, "install"}:
            if flags & {"--frozen-lockfile", "--immutable"}:
                return PASS, "yarn install with a frozen lockfile"
            if r.yarn_berry:
                if "--no-immutable" in flags:
                    return FAIL, "yarn install --no-immutable"
                return PASS, "yarn install (Yarn 2+ is immutable by default in CI)"
            return FAIL, "Yarn 1 install without --frozen-lockfile"
        if sub == "add" and not glob:
            return FAIL, "yarn add in CI changes the lockfile"
        return None
    if tool == "bun":
        if sub in {"install", "i"}:
            frozen_cfg = _truthy(((r.bunfig or {}).get("install") or {}).get("frozenLockfile", ""))
            if "--frozen-lockfile" in flags or frozen_cfg:
                return PASS, "bun install with a frozen lockfile"
            return FAIL, "bun install without --frozen-lockfile"
        if sub == "add" and not glob:
            return FAIL, "bun add in CI changes the lockfile"
        return None
    return None


def _install_steps(r: Repo):
    for wf, s in iter_steps(r):
        for cmd in run_commands(s):
            res = classify_install(cmd, r)
            if res:
                yield wf, cmd, res


# ---------------------------------------------------------------------------------------------
# 5b. CI installs use the lockfile as-is
# ---------------------------------------------------------------------------------------------
def check_ci_frozen_install(r: Repo) -> Result:
    id_, item = "ci-frozen-install", 5
    found = list(_install_steps(r))
    if not found:
        return Result(id_, item, NA, "no package install commands in GitHub workflows")
    bad = [(wf, cmd, why) for wf, cmd, (st, why) in found if st == FAIL]
    if bad:
        return Result(id_, item, FAIL, f"{len(bad)} of {len(found)} CI installs can change the lockfile",
                      sorted({f"{wf.path}:{line_of(wf.text, cmd) or ''}".rstrip(":") for wf, cmd, _ in bad}),
                      [why for _, _, why in bad])
    return Result(id_, item, PASS, f"{len(found)} CI install(s) use the lockfile as-is",
                  sorted({wf.path for wf, _, _ in found}))


# ---------------------------------------------------------------------------------------------
# 6. Exact versions for security-sensitive dependencies
# ---------------------------------------------------------------------------------------------
# Packages that handle auth, secrets, networking, crypto, payments or user data. A judgment call:
# the post names the categories, not packages. Extend with --sensitive.
SENSITIVE_PREFIXES = (
    "@supabase/", "@auth/", "@clerk/", "@auth0/", "@okta/", "@aws-sdk/", "@google-cloud/", "@azure/",
    "@stripe/", "@noble/", "@prisma/", "passport",
)
SENSITIVE_NAMES = {
    "supabase", "next-auth", "better-auth", "lucia", "openid-client", "firebase", "firebase-admin", "iron-session",
    "express-session", "jsonwebtoken", "jose", "jwt-decode", "bcrypt", "bcryptjs", "argon2", "crypto-js",
    "tweetnacl", "node-forge", "dotenv", "aws-sdk", "axios", "node-fetch", "undici", "got", "ky", "ws", "socket.io",
    "socket.io-client", "express", "fastify", "koa", "hono", "http-proxy", "cookie", "cookie-parser", "cors",
    "helmet", "stripe", "pg", "postgres", "mysql2", "mongoose", "mongodb", "prisma", "drizzle-orm", "redis",
    "ioredis", "nodemailer", "resend",
}
EXACT = re.compile(r"^=?v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$")
DEP_FIELDS = ("dependencies", "devDependencies", "optionalDependencies")
NOT_REGISTRY = ("workspace:", "file:", "link:", "portal:", "git", "http:", "https:", "github:", "catalog:", "patch:")


def is_sensitive(name: str, extra: set[str]) -> bool:
    return name in SENSITIVE_NAMES or name in extra or name.startswith(SENSITIVE_PREFIXES) or any(
        e.endswith("/") and name.startswith(e) for e in extra
    )


def check_sensitive_pins(r: Repo, extra: set[str]) -> Result:
    id_, item = "sensitive-pins", 6
    if not r.package_jsons:
        return Result(id_, item, NA, "no package.json files")
    ranged, exact = [], 0
    where = set()
    for path, text, data in r.package_jsons:
        for fld in DEP_FIELDS:
            deps = data.get(fld)
            if not isinstance(deps, dict):
                continue
            for name, spec in deps.items():
                if not isinstance(spec, str) or not is_sensitive(name, extra):
                    continue
                s = spec.strip()
                if s.startswith("npm:"):
                    s = s.rsplit("@", 1)[-1] if "@" in s[4:] else ""
                if not s or s.startswith(NOT_REGISTRY):
                    continue
                if EXACT.match(s):
                    exact += 1
                else:
                    ranged.append(f"{name}@{spec} ({path})")
                    ln = line_of(text, f'"{name}"')
                    where.add(f"{path}:{ln}" if ln else path)
    total = exact + len(ranged)
    if total == 0:
        return Result(id_, item, NA, "no security-sensitive dependencies found (see README for the list)")
    if ranged:
        return Result(id_, item, FAIL, f"{len(ranged)} of {total} security-sensitive dependencies use a version range",
                      sorted(where)[:20], ranged)
    return Result(id_, item, PASS, f"all {total} security-sensitive dependencies pinned to exact versions")


# ---------------------------------------------------------------------------------------------
# 7. Supabase packages come from the @supabase/ scope
# ---------------------------------------------------------------------------------------------
OFFICIAL_BARE = {
    "supabase-js", "ssr", "server", "auth-js", "postgrest-js", "realtime-js", "storage-js", "functions-js",
    "gotrue-js", "auth-helpers-nextjs", "auth-helpers-react", "auth-helpers-sveltekit", "auth-helpers-remix",
    "auth-ui-react", "auth-ui-shared",
}
LOOKALIKES = {"supabase-javascript", "supabasejs", "supabase-sdk"} | {
    b if b.startswith("supabase") else f"supabase-{b}" for b in OFFICIAL_BARE
}
OFFICIAL_UNSCOPED = {"supabase"}  # the Supabase CLI is published unscoped


def levenshtein(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def supabase_verdict(name: str) -> str | None:
    """FAIL for a likely typosquat, WARN for a third-party package worth a look, None if fine or unrelated."""
    if name.startswith("@supabase/") or name in OFFICIAL_UNSCOPED:
        return None
    if name.startswith("@"):
        scope, _, bare = name[1:].partition("/")
        if "supabase" not in scope and levenshtein(scope, "supabase") <= 2:
            return FAIL
        return WARN if "supabase" in bare and bare in OFFICIAL_BARE | {"supabase"} else None
    # Edit distance only for names without "supabase" in them (supabse, supbase), so y-supabase is not flagged.
    if name in LOOKALIKES or ("supabase" not in name and levenshtein(name, "supabase") <= 2):
        return FAIL
    return WARN if "supabase" in name else None


_PNPM_KEY = re.compile(r"^/?(@[^/@]+/[^/@(]+|[^/@(]+)")
_YARN_ENTRY = re.compile(r'(?:^|,\s*)"?(@?[^@\s",]+(?:/[^@\s",]+)?)@')
_BUN_ENTRY = re.compile(r'\[\s*"(@?[^"@/]+(?:/[^"@]+)?)@')


def lockfile_names(r: Repo) -> set[str]:
    names: set[str] = set()
    for lf in r.lockfiles:
        text = read_text(r.root / lf)
        if not text:
            continue
        if lf in {"package-lock.json", "npm-shrinkwrap.json"}:
            data = safe_json(text) or {}
            for k in (data.get("packages") or {}):
                if "node_modules/" in k:
                    names.add(k.rsplit("node_modules/", 1)[1])

            def walk(deps):
                for k, v in (deps or {}).items():
                    names.add(k)
                    if isinstance(v, dict):
                        walk(v.get("dependencies"))
            walk(data.get("dependencies"))
        elif lf == "pnpm-lock.yaml":
            data = safe_yaml(text) or {}
            for sect in ("packages", "snapshots"):
                for k in (data.get(sect) or {}):
                    m = _PNPM_KEY.match(str(k))
                    if m:
                        names.add(m.group(1))
        elif lf == "yarn.lock":
            for line in text.splitlines():
                if line and not line[0].isspace() and line.rstrip().endswith(":") and not line.startswith("#"):
                    names.update(_YARN_ENTRY.findall(line))
        elif lf == "bun.lock":
            names.update(_BUN_ENTRY.findall(text))
    return names


def check_supabase_scope(r: Repo) -> Result:
    id_, item = "supabase-scope", 7
    if not r.package_jsons and not r.lockfiles:
        return Result(id_, item, NA, "no package.json or lockfile")
    declared: dict[str, str] = {}
    for path, text, data in r.package_jsons:
        for fld in DEP_FIELDS + ("peerDependencies",):
            for name in (data.get(fld) or {}) if isinstance(data.get(fld), dict) else {}:
                declared.setdefault(name, path)
    locked = lockfile_names(r)
    fails, warns = [], []
    for name in sorted(set(declared) | locked):
        v = supabase_verdict(name)
        src = declared.get(name) or "lockfile"
        if v == FAIL:
            fails.append(f"{name} ({src})")
        elif v == WARN:
            warns.append(f"{name} ({src})")
    official = sorted(n for n in set(declared) | locked if n.startswith("@supabase/"))
    if fails:
        return Result(id_, item, FAIL, f"{len(fails)} package name(s) look like a Supabase typosquat", [], fails + warns)
    if warns:
        return Result(id_, item, WARN, f"{len(warns)} unscoped third-party package(s) named like Supabase; check the maintainer",
                      [], warns)
    if not official:
        return Result(id_, item, PASS, "no Supabase packages, and no lookalikes")
    return Result(id_, item, PASS, f"{len(official)} Supabase package(s), all under @supabase/")


# ---------------------------------------------------------------------------------------------
# 8. GitHub Actions pinned to full commit SHAs
# ---------------------------------------------------------------------------------------------
SHA40 = re.compile(r"^[0-9a-f]{40}$")


def check_actions_pinned(r: Repo) -> Result:
    id_, item = "actions-pinned", 8
    uses = list(iter_uses(r))
    remote = [(wf, u) for wf, u in uses if not u.startswith("./")]
    if not remote:
        return Result(id_, item, NA, "no third-party actions or reusable workflows")
    bad = []
    for wf, u in remote:
        if u.startswith("docker://"):
            ok = "@sha256:" in u
        else:
            ref = u.rsplit("@", 1)[1] if "@" in u else ""
            ok = bool(SHA40.match(ref))
        if not ok:
            ln = line_of(wf.text, u)
            bad.append((f"{wf.path}:{ln}" if ln else wf.path, u))
    if bad:
        return Result(id_, item, FAIL, f"{len(bad)} of {len(remote)} action references use a tag or branch, not a commit SHA",
                      sorted({w for w, _ in bad})[:20], sorted({u for _, u in bad}))
    return Result(id_, item, PASS, f"all {len(remote)} action references pinned to commit SHAs")


# ---------------------------------------------------------------------------------------------
# 9. No pull_request_target workflow that checks out PR code
# ---------------------------------------------------------------------------------------------
PR_REF_MARKERS = ("github.event.pull_request.head", "github.head_ref", "refs/pull/", "github.event.pull_request.merge",
                  "github.event.number", "github.event.pull_request.number")
PR_RUN_MARKERS = ("gh pr checkout", "git fetch origin pull/", "git fetch origin refs/pull", "pull/${{")


def _triggers(data) -> set[str]:
    on = data.get("on", data.get(True)) if isinstance(data, dict) else None  # YAML 1.1 reads `on` as True
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return {str(x) for x in on}
    if isinstance(on, dict):
        return {str(k) for k in on}
    return set()


def check_prt_checkout(r: Repo) -> Result:
    id_, item = "prt-checkout", 9
    prt = [wf for wf in r.workflows if "pull_request_target" in _triggers(wf.data)]
    if not r.workflows:
        return Result(id_, item, NA, "no GitHub workflows")
    if not prt:
        return Result(id_, item, PASS, "no workflow uses pull_request_target")
    danger, where = [], []
    for wf in prt:
        jobs = wf.data.get("jobs") if isinstance(wf.data, dict) else None
        for job in (jobs.values() if isinstance(jobs, dict) else []):
            steps = job.get("steps") if isinstance(job, dict) else None
            for s in steps if isinstance(steps, list) else []:
                if not isinstance(s, dict):
                    continue
                uses = s.get("uses") if isinstance(s.get("uses"), str) else ""
                ref = str(((s.get("with") or {}) if isinstance(s.get("with"), dict) else {}).get("ref", ""))
                run = s.get("run") if isinstance(s.get("run"), str) else ""
                if uses.startswith("actions/checkout") and any(m in ref for m in PR_REF_MARKERS):
                    danger.append(f"{wf.path}: checkout of {ref}")
                    ln = line_of(wf.text, ref)
                    where.append(f"{wf.path}:{ln}" if ln else wf.path)
                elif any(m in run for m in PR_RUN_MARKERS):
                    danger.append(f"{wf.path}: run step fetches PR code")
                    where.append(wf.path)
    if danger:
        return Result(id_, item, FAIL, "pull_request_target workflow checks out PR code", where, danger)
    return Result(id_, item, WARN, f"{len(prt)} workflow(s) use pull_request_target without an obvious PR checkout; "
                  "review them by hand", [wf.path for wf in prt])


# ---------------------------------------------------------------------------------------------
# 10. npm audit signatures in install workflows (non-blocking in the post)
# ---------------------------------------------------------------------------------------------
def check_audit_signatures(r: Repo) -> Result:
    id_, item = "audit-signatures", 10
    installs = list(_install_steps(r))
    if not installs:
        return Result(id_, item, NA, "no package install commands in GitHub workflows")
    has = [wf.path for wf in r.workflows if "npm audit signatures" in wf.text]
    if has:
        return Result(id_, item, PASS, "npm audit signatures runs in CI", sorted(set(has)))
    return Result(id_, item, WARN, "no npm audit signatures step (the post suggests a non-blocking one)")


ALL_IDS = [
    "release-age", "install-scripts", "exotic-deps", "package-manager-pin", "lockfile-committed",
    "ci-frozen-install", "sensitive-pins", "supabase-scope", "actions-pinned", "prt-checkout", "audit-signatures",
]


def run_all(r: Repo, min_release_days: float = 3, sensitive_extra: set[str] | None = None) -> list[Result]:
    extra = sensitive_extra or set()
    return [
        check_release_age(r, min_release_days),
        check_install_scripts(r),
        check_exotic_deps(r),
        check_package_manager_pin(r),
        check_lockfile_committed(r),
        check_ci_frozen_install(r),
        check_sensitive_pins(r, extra),
        check_supabase_scope(r),
        check_actions_pinned(r),
        check_prt_checkout(r),
        check_audit_signatures(r),
    ]
