"""One passing and one failing repo per check, built in a temp directory."""

import json
import textwrap

import pytest

from supplycheck.checks import (
    FAIL, NA, PASS, WARN,
    check_actions_pinned, check_audit_signatures, check_ci_frozen_install, check_exotic_deps,
    check_install_scripts, check_lockfile_committed, check_package_manager_pin, check_prt_checkout,
    check_release_age, check_sensitive_pins, check_supabase_scope, classify_install, supabase_verdict,
)
from supplycheck.cli import main
from supplycheck.repo import load

SHA = "1f9a0c22da41e6ebfa534300ef656b67ce0c5b94"
PNPM_PIN = "pnpm@11.0.0+sha512." + "ab" * 64


def make(tmp_path, files: dict):
    for name, content in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, (dict, list)):
            content = json.dumps(content, indent=2)
        p.write_text(textwrap.dedent(content))
    return load(tmp_path)


def pkg(**extra):
    return {"name": "app", "version": "1.0.0", **extra}


# ---- 1. release age -----------------------------------------------------------------------------
def test_release_age_pnpm_pass(tmp_path):
    r = make(tmp_path, {"package.json": pkg(packageManager=PNPM_PIN), "pnpm-workspace.yaml": "minimumReleaseAge: 10080\n"})
    res = check_release_age(r, 3)
    assert res.status == PASS and res.where == ["pnpm-workspace.yaml:1"]


def test_release_age_pnpm11_default_is_one_day(tmp_path):
    r = make(tmp_path, {"package.json": pkg(packageManager=PNPM_PIN), "pnpm-lock.yaml": "lockfileVersion: '9.0'\n"})
    res = check_release_age(r, 3)
    assert res.status == FAIL and "default" in res.detail


def test_release_age_npm_fail_when_unset(tmp_path):
    r = make(tmp_path, {"package.json": pkg(), "package-lock.json": {"lockfileVersion": 3}})
    assert check_release_age(r, 3).status == FAIL


def test_release_age_npm_days(tmp_path):
    r = make(tmp_path, {"package.json": pkg(), ".npmrc": "min-release-age=7\n"})
    assert check_release_age(r, 3).status == PASS


def test_release_age_yarn_and_bun(tmp_path):
    y = make(tmp_path / "y", {"package.json": pkg(packageManager="yarn@4.5.0"), ".yarnrc.yml": "npmMinimalAgeGate: '7d'\n"})
    assert check_release_age(y, 3).status == PASS
    b = make(tmp_path / "b", {"package.json": pkg(), "bun.lock": "{}", "bunfig.toml": "[install]\nminimumReleaseAge = 86400\n"})
    assert check_release_age(b, 3).status == FAIL  # one day


# ---- 2. install scripts -------------------------------------------------------------------------
def test_install_scripts_npm(tmp_path):
    ok = make(tmp_path / "ok", {"package.json": pkg(), ".npmrc": "ignore-scripts=true\n"})
    bad = make(tmp_path / "bad", {"package.json": pkg()})
    assert check_install_scripts(ok).status == PASS
    assert check_install_scripts(bad).status == FAIL


def test_install_scripts_pnpm(tmp_path):
    ok = make(tmp_path / "ok", {"package.json": pkg(packageManager=PNPM_PIN), "pnpm-workspace.yaml": "allowBuilds:\n  esbuild: true\n"})
    danger = make(tmp_path / "d", {"package.json": pkg(packageManager=PNPM_PIN), "pnpm-workspace.yaml": "dangerouslyAllowAllBuilds: true\n"})
    unset = make(tmp_path / "u", {"package.json": pkg(packageManager=PNPM_PIN)})
    assert check_install_scripts(ok).status == PASS
    assert check_install_scripts(danger).status == FAIL
    assert check_install_scripts(unset).status == WARN


def test_install_scripts_yarn_berry(tmp_path):
    ok = make(tmp_path / "ok", {"package.json": pkg(packageManager="yarn@4.5.0"), ".yarnrc.yml": "enableScripts: false\n"})
    bad = make(tmp_path / "bad", {"package.json": pkg(packageManager="yarn@4.5.0"), ".yarnrc.yml": "enableScripts: true\n"})
    assert check_install_scripts(ok).status == PASS
    assert check_install_scripts(bad).status == FAIL


# ---- 3. exotic deps -----------------------------------------------------------------------------
def test_exotic_npm(tmp_path):
    rc = "allow-git=root\nallow-remote=root\nallow-file=root\nallow-directory=root\n"
    ok = make(tmp_path / "ok", {"package.json": pkg(), ".npmrc": rc})
    bad = make(tmp_path / "bad", {"package.json": pkg(), ".npmrc": "allow-git=root\n"})
    assert check_exotic_deps(ok).status == PASS
    res = check_exotic_deps(bad)
    assert res.status == FAIL and "allow-remote" in res.detail


def test_exotic_pnpm(tmp_path):
    ok = make(tmp_path / "ok", {"package.json": pkg(packageManager=PNPM_PIN)})  # pnpm 11 default
    bad = make(tmp_path / "bad", {"package.json": pkg(packageManager="pnpm@10.4.1")})
    off = make(tmp_path / "off", {"package.json": pkg(packageManager=PNPM_PIN), "pnpm-workspace.yaml": "blockExoticSubdeps: false\n"})
    assert check_exotic_deps(ok).status == PASS
    assert check_exotic_deps(bad).status == FAIL
    assert check_exotic_deps(off).status == FAIL


# ---- 4. packageManager pin ----------------------------------------------------------------------
@pytest.mark.parametrize("pm,status", [
    (PNPM_PIN, PASS),
    ("pnpm@10.4.1", FAIL),
    ("pnpm@^10+sha512.abc", FAIL),
    (None, FAIL),
])
def test_package_manager_pin(tmp_path, pm, status):
    r = make(tmp_path, {"package.json": pkg(**({"packageManager": pm} if pm else {}))})
    assert check_package_manager_pin(r).status == status


# ---- 5a. lockfile committed ---------------------------------------------------------------------
def test_lockfile(tmp_path):
    ok = make(tmp_path / "ok", {"package.json": pkg(), "package-lock.json": {"lockfileVersion": 3}})
    missing = make(tmp_path / "m", {"package.json": pkg()})
    ignored = make(tmp_path / "i", {"package.json": pkg(), "package-lock.json": {}, ".gitignore": "node_modules\n/package-lock.json\n"})
    assert check_lockfile_committed(ok).status == PASS
    assert check_lockfile_committed(missing).status == FAIL
    assert check_lockfile_committed(ignored).status == FAIL


# ---- 5b. frozen installs in CI ------------------------------------------------------------------
def wf(steps: str, on: str = "pull_request") -> str:
    return f"on: {on}\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n" + textwrap.indent(textwrap.dedent(steps), "      ")


def test_ci_frozen(tmp_path):
    ok = make(tmp_path / "ok", {"package.json": pkg(), ".github/workflows/ci.yml": wf("- run: npm ci\n")})
    bad = make(tmp_path / "bad", {"package.json": pkg(), ".github/workflows/ci.yml": wf("- run: |\n    npm install\n    npm test\n")})
    none = make(tmp_path / "none", {"package.json": pkg()})
    assert check_ci_frozen_install(ok).status == PASS
    res = check_ci_frozen_install(bad)
    assert res.status == FAIL and res.where == [".github/workflows/ci.yml:7"]
    assert check_ci_frozen_install(none).status == NA


def test_classify_install(tmp_path):
    r = make(tmp_path, {"package.json": pkg()})
    assert classify_install("npm i -g vercel", r) is None
    assert classify_install("npm test", r) is None
    assert classify_install("CI=1 npm install", r)[0] == FAIL
    assert classify_install("pnpm install --no-frozen-lockfile", r)[0] == FAIL
    assert classify_install("pnpm install", r)[0] == PASS
    assert classify_install("yarn", r)[0] == FAIL  # Yarn 1 without --frozen-lockfile
    assert classify_install("yarn install --frozen-lockfile", r)[0] == PASS
    assert classify_install("bun install", r)[0] == FAIL


# ---- 6. sensitive pins --------------------------------------------------------------------------
def test_sensitive_pins(tmp_path):
    ok = make(tmp_path / "ok", {"package.json": pkg(dependencies={"@supabase/supabase-js": "2.49.1", "react": "^19.0.0"})})
    bad = make(tmp_path / "bad", {"package.json": pkg(dependencies={"@supabase/supabase-js": "^2.49.1", "stripe": "~17.0.0"})})
    alias = make(tmp_path / "alias", {"package.json": pkg(dependencies={"jose": "npm:jose@5.9.6", "pg": "workspace:*"})})
    assert check_sensitive_pins(ok, set()).status == PASS
    res = check_sensitive_pins(bad, set())
    assert res.status == FAIL and len(res.findings) == 2
    assert check_sensitive_pins(alias, set()).status == PASS


def test_sensitive_extra(tmp_path):
    r = make(tmp_path, {"package.json": pkg(dependencies={"@acme/vault": "^1.0.0"})})
    assert check_sensitive_pins(r, set()).status == NA
    assert check_sensitive_pins(r, {"@acme/"}).status == FAIL


# ---- 7. supabase scope --------------------------------------------------------------------------
@pytest.mark.parametrize("name,verdict", [
    ("@supabase/supabase-js", None),
    ("supabase", None),  # the official CLI is unscoped
    ("supabase-javascript", FAIL),  # the typosquat named in the post
    ("supabase-js", FAIL),
    ("supabse", FAIL),
    ("@supabsae/ssr", FAIL),
    ("@nuxtjs/supabase", WARN),
    ("supabase-cache-helpers", WARN),
    ("y-supabase", WARN),  # a real Yjs provider, two edits from "supabase"; must not be flagged as a typosquat
    ("react", None),
])
def test_supabase_verdict(name, verdict):
    assert supabase_verdict(name) == verdict


def test_supabase_scope_reads_lockfiles(tmp_path):
    ok = make(tmp_path / "ok", {"package.json": pkg(dependencies={"@supabase/supabase-js": "2.49.1"})})
    lock = {"lockfileVersion": 3, "packages": {"": {}, "node_modules/supabase-javascript": {"version": "1.0.0"}}}
    bad = make(tmp_path / "bad", {"package.json": pkg(), "package-lock.json": lock})
    yarn = make(tmp_path / "y", {"package.json": pkg(), "yarn.lock": '"@supabse/supabase-js@^2.0.0":\n  version "2.0.0"\n'})
    pnpm = make(tmp_path / "p", {"package.json": pkg(), "pnpm-lock.yaml": "lockfileVersion: '9.0'\npackages:\n  supabase-js@1.0.0:\n    resolution: {}\n"})
    bun = make(tmp_path / "b", {"package.json": pkg(), "bun.lock": '{\n  "packages": {\n    "supabse": ["supabse@1.0.0", "", {}, "sha512-x"],\n  }\n}\n'})
    assert check_supabase_scope(ok).status == PASS
    for r in (bad, yarn, pnpm, bun):
        assert check_supabase_scope(r).status == FAIL


# ---- 8. actions pinned --------------------------------------------------------------------------
def test_actions_pinned(tmp_path):
    ok = make(tmp_path / "ok", {".github/workflows/ci.yml": wf(f"- uses: actions/checkout@{SHA} # v6\n- uses: ./local\n")})
    bad = make(tmp_path / "bad", {".github/workflows/ci.yml": wf("- uses: actions/checkout@v4\n")})
    reusable = make(tmp_path / "r", {".github/workflows/ci.yml": "on: push\njobs:\n  x:\n    uses: org/repo/.github/workflows/a.yml@main\n"})
    composite = make(tmp_path / "c", {".github/actions/setup/action.yml": "runs:\n  using: composite\n  steps:\n    - uses: actions/setup-node@v4\n"})
    assert check_actions_pinned(ok).status == PASS
    res = check_actions_pinned(bad)
    assert res.status == FAIL and res.where == [".github/workflows/ci.yml:6"]
    assert check_actions_pinned(reusable).status == FAIL
    assert check_actions_pinned(composite).status == FAIL


# ---- 9. pull_request_target ---------------------------------------------------------------------
def test_prt(tmp_path):
    safe = make(tmp_path / "s", {".github/workflows/l.yml": wf("- uses: actions/labeler@v5\n", on="pull_request_target")})
    bad_steps = f"- uses: actions/checkout@{SHA}\n  with:\n    ref: ${{{{ github.event.pull_request.head.sha }}}}\n- run: npm ci\n"
    bad = make(tmp_path / "b", {".github/workflows/t.yml": wf(bad_steps, on="[pull_request_target]")})
    gh = make(tmp_path / "g", {".github/workflows/t.yml": wf("- run: gh pr checkout ${{ github.event.number }}\n", on="pull_request_target")})
    none = make(tmp_path / "n", {".github/workflows/ci.yml": wf("- run: npm ci\n")})
    assert check_prt_checkout(safe).status == WARN
    assert check_prt_checkout(bad).status == FAIL
    assert check_prt_checkout(gh).status == FAIL
    assert check_prt_checkout(none).status == PASS


# ---- 10. npm audit signatures -------------------------------------------------------------------
def test_audit_signatures(tmp_path):
    ok = make(tmp_path / "ok", {".github/workflows/ci.yml": wf("- run: npm ci\n- run: npm audit signatures\n  continue-on-error: true\n")})
    missing = make(tmp_path / "m", {".github/workflows/ci.yml": wf("- run: npm ci\n")})
    assert check_audit_signatures(ok).status == PASS
    assert check_audit_signatures(missing).status == WARN


# ---- safety and CLI -----------------------------------------------------------------------------
def test_symlinks_are_not_followed(tmp_path):
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps(pkg(dependencies={"supabase-javascript": "1.0.0"})))
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package.json").symlink_to(outside)
    r = load(repo)
    assert r.package_json is None and r.package_jsons == []


def test_cli_exit_codes(tmp_path, capsys):
    root = tmp_path / "r"
    make(root, {"package.json": pkg()})
    assert main([str(root)]) == 1
    assert main([str(root), "--warn-only"]) == 0
    capsys.readouterr()
    assert main([str(root), "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert {x["id"] for x in data["results"]} >= {"release-age", "supabase-scope"}


def test_fully_hardened_repo_passes(tmp_path):
    files = {
        "package.json": pkg(packageManager=PNPM_PIN, dependencies={"@supabase/supabase-js": "2.49.1"}),
        "pnpm-lock.yaml": "lockfileVersion: '9.0'\npackages:\n  '@supabase/supabase-js@2.49.1':\n    resolution: {}\n",
        "pnpm-workspace.yaml": "minimumReleaseAge: 10080\nallowBuilds:\n  esbuild: true\nblockExoticSubdeps: true\n",
        ".github/workflows/ci.yml": wf(f"- uses: actions/checkout@{SHA}\n- run: pnpm install --frozen-lockfile\n"
                                      "- run: npm audit signatures\n  continue-on-error: true\n"),
    }
    root = tmp_path / "r"
    make(root, files)
    assert main([str(root)]) == 0
