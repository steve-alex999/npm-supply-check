# npm-supply-check

The checklist from Supabase's post
[**Protecting your Supabase projects from npm supply chain attacks**](https://supabase.com/blog/protecting-your-supabase-projects-from-npm-supply-chain-attacks)
(Katerina Skroumpelou, May 26, 2026), as a check that runs the same way on every pull request.

The post ends with a prompt you paste into a coding agent to audit a repo. That works once, but an agent's audit
can differ between runs and doesn't run on its own when a later pull request changes a lockfile or a workflow.
This tool turns the same checklist into fixed rules. Each result points to the file and line that decided it.

It **reads files only**. It never installs packages, never runs code from the repo and never uses the network.
It ignores symlinks, so a repo can't point it at files outside itself.

Not affiliated with Supabase.

## Usage

```bash
pip install git+https://github.com/steve-alex999/npm-supply-check
npm-supply-check path/to/repo            # text report; exit 1 if any check fails
npm-supply-check path/to/repo --json     # machine-readable
npm-supply-check . --ignore sensitive-pins --min-release-age-days 7
```

As a GitHub Action (pin it to a commit SHA, as check 8 asks):

```yaml
on: pull_request
permissions:
  contents: read
jobs:
  supply-chain:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: steve-alex999/npm-supply-check@<commit-sha>
        with:
          warn-only: "false"          # "true" reports without failing the job
          args: "--ignore sensitive-pins"
```

Sample output (this tool run on another of my projects, [lockwatch](https://github.com/steve-alex999/lockwatch)):

```text
PASS   5  ci-frozen-install    2 CI install(s) use the lockfile as-is  [.github/workflows/ci.yml]
FAIL   6  sensitive-pins       2 of 2 security-sensitive dependencies use a version range  [api/package.json:25, eval/bench/package.json:1]
                              - fastify@^5.12.5 (api/package.json)
                              - express@^5.3.0 (eval/bench/package.json)
PASS   7  supabase-scope       no Supabase packages, and no lookalikes
FAIL   8  actions-pinned       10 of 10 action references use a tag or branch, not a commit SHA  [.github/workflows/ci.yml:18, .github/workflows/ci.yml:19, .github/workflows/ci.yml:22, ...]
                              - Swatinem/rust-cache@v2
                              - actions/checkout@v4
                              - actions/setup-node@v4
                              - dtolnay/rust-toolchain@stable
PASS   9  prt-checkout         no workflow uses pull_request_target
WARN  10  audit-signatures     no npm audit signatures step (the post suggests a non-blocking one)
```

## The checks

Numbers follow the post's checklist. Status is `pass`, `fail`, `warn` (worth a look, never fails the run) or `n/a`.

| # | id | Passes when | Reads |
|---|---|---|---|
| 1 | `release-age` | a release-age quarantine of at least 3 days is set (`--min-release-age-days`; the post's prompt uses 7). pnpm `minimumReleaseAge` (minutes), npm `min-release-age` (days), Yarn `npmMinimalAgeGate`, bun `minimumReleaseAge` (seconds). pnpm 11's 24-hour default counts as 1 day | `pnpm-workspace.yaml`, `package.json`, `.npmrc`, `.yarnrc.yml`, `bunfig.toml` |
| 2 | `install-scripts` | dependency install scripts are off by default: `ignore-scripts=true`, a pnpm `allowBuilds` / `onlyBuiltDependencies` list, Yarn `enableScripts: false`, or bun (which runs them only for `trustedDependencies`) | same |
| 3 | `exotic-deps` | git, tarball and file dependencies are blocked: pnpm `blockExoticSubdeps` (default in pnpm 11), npm `allow-git/remote/file/directory=root`, Yarn `approvedGitRepositories` | same |
| 4 | `package-manager-pin` | `packageManager` is an exact version plus a hash, e.g. `pnpm@11.0.0+sha512.…` | `package.json` |
| 5 | `lockfile-committed` | a lockfile is at the root and `.gitignore` doesn't exclude it | root, `.gitignore` |
| 5 | `ci-frozen-install` | every install in CI uses the lockfile as-is: `npm ci`, `--frozen-lockfile`, or pnpm / Yarn 2+ (frozen by default in CI) | `.github/workflows`, composite actions |
| 6 | `sensitive-pins` | dependencies that handle auth, secrets, networking, crypto, payments or user data use exact versions, not `^` or `~` | every `package.json` |
| 7 | `supabase-scope` | no package is a likely Supabase typosquat: unscoped copies of official names (`supabase-js`, `supabase-javascript`, …), names one or two letters from `supabase`, or scopes one or two letters from `@supabase` | every `package.json` and the lockfile |
| 8 | `actions-pinned` | every third-party action and reusable workflow is pinned to a 40-character commit SHA (docker actions to a digest) | workflows, composite actions |
| 9 | `prt-checkout` | no `pull_request_target` workflow checks out PR code (the TanStack pattern in the post). `pull_request_target` without a PR checkout is a `warn` | workflows |
| 10 | `audit-signatures` | CI runs `npm audit signatures`; missing is a `warn`, since the post asks for a non-blocking step | workflows |

### Limits

- Config is read from the repo root. In a monorepo with separate package-manager settings per package, only the
  root's settings are checked; checks 6 and 7 do read every `package.json`.
- Check 6 uses a fixed list of packages (in `supplycheck/checks.py`, `SENSITIVE_*`). The post names categories, not
  packages, so the list is a judgment call. Add your own with `--sensitive PKG` or `--sensitive @scope/`.
- Check 7 is a name check. It can't tell whether a correctly named package is safe; that needs a scanner such as
  Socket, npq, Snyk or my [lockwatch](https://github.com/steve-alex999/lockwatch), the "second line of defense"
  the post describes.
- Check 9 looks for the common checkout patterns. A workflow that pulls PR code some other way can pass; read
  any `pull_request_target` workflow by hand.
- Where this tool and the post describe a package manager's defaults differently, the README and the output
  say which one the check follows (for example pnpm's frozen lockfile in CI).

## Results on public repos

On Dec 11, 2026 I ran every check on **147 public repos that use Supabase**. These were the most-starred
TypeScript and JavaScript results of a GitHub search for "supabase" (150 per language), minus forks, archived
repos and the `supabase` and `supabase-community` organizations, keeping only repos whose root `package.json`
depends on `@supabase/supabase-js` or `@supabase/ssr`. The list is in `eval/repos-2026-12-11.txt`; the scripts are
`eval/select_repos.py` and `eval/run.py`. Each repo was cloned with only its top-level files, `.github/` and
`package.json` files. Nothing was installed or run.

| # | Check | Result (of 147 unless stated) |
|---|---|---|
| 1 | Release-age quarantine of 3+ days | **0**. Two repos set one explicitly (1 and 2 days); three more get pnpm 11's 1-day default |
| 2 | Dependency install scripts blocked | 16 (9 with an explicit pnpm list, 7 on bun). 15 more are on pnpm without an explicit list and 1 on Yarn without the setting (`warn`); 115 fail |
| 3 | Git, tarball and file dependencies blocked | 4 (all pnpm 11 defaults); 21 not applicable |
| 4 | `packageManager` pinned with a hash | 2 |
| 5 | Lockfile committed | 119 with one lockfile; 22 with lockfiles from more than one package manager; 6 with none |
| 5 | CI installs use the lockfile as-is | 25 of the 34 repos that install packages in CI |
| 6 | Security-sensitive dependencies on exact versions | 3 |
| 7 | No Supabase typosquat | 147. Five have third-party packages with "supabase" in the name (`warn`) |
| 8 | Actions pinned to commit SHAs | 3 of the 46 repos that use third-party actions |
| 9 | No `pull_request_target` checkout of PR code | No failures. Six repos use `pull_request_target` without an obvious PR checkout (`warn`) |
| 10 | `npm audit signatures` in CI | 0 of the 34 repos that install packages in CI |

No repo passed every check that applied to it. Totals are in `eval/results/summary-2026-12-11.json`.

What I take from it:

- **The cheapest defenses are the rarest.** A release-age quarantine is one line of config, and none of the 147
  repos has one of three days or more. The post says most malicious versions are pulled within 24 to 48 hours.
- **Defaults do most of the work.** Most passes on checks 2 and 3 come from pnpm 11 and bun defaults, not settings
  anyone wrote. Upgrading the package manager, the post's first step, would move these numbers more than any one
  setting.
- **Nobody had a Supabase typosquat installed.** That is the good news, and check 7 is the cheapest to keep passing.

Caveats: most-starred is not the same as most-used in production, and many of these are templates and side
projects. Check 6 depends on my list of sensitive packages. Per-repo results are not published: checks 8 and 9 can
point at weaknesses in someone's CI, so they belong with each project's maintainers, not in a README.

## Development

```bash
python -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/pytest -q
```

Each check has at least one passing and one failing case in `tests/test_checks.py`.

## How this was built

Specified by Stephen Guzzarlapudi and built with Claude Code.

## License

MIT
