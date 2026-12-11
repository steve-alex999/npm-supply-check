"""Read a repository's package-manager and CI config files without running anything.

Every read is a plain file read. Symlinks are skipped so a repo cannot point the checker at files
outside itself, and very large files are skipped.
"""

from __future__ import annotations

import json
import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

import yaml

MAX_BYTES = 50 * 1024 * 1024
SKIP_DIRS = {"node_modules", ".git", ".next", "dist", "build", ".turbo", ".venv", "vendor"}

LOCKFILES = {
    "pnpm-lock.yaml": "pnpm",
    "package-lock.json": "npm",
    "npm-shrinkwrap.json": "npm",
    "yarn.lock": "yarn",
    "bun.lock": "bun",
    "bun.lockb": "bun",
}


def read_text(path: Path) -> str | None:
    """Return the file's text, or None if it is missing, a symlink, too large, or unreadable."""
    try:
        if path.is_symlink() or not path.is_file():
            return None
        if path.stat().st_size > MAX_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def line_of(text: str | None, needle: str) -> int | None:
    """1-based line number of the first line containing needle."""
    if not text:
        return None
    for i, line in enumerate(text.splitlines(), 1):
        if needle in line:
            return i
    return None


def parse_npmrc(text: str | None) -> dict[str, str]:
    """Parse .npmrc / .yarnrc (classic) style key=value or 'key value' lines. Keys are lowercased."""
    out: dict[str, str] = {}
    if not text:
        return out
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if "=" in line:
            k, v = line.split("=", 1)
        elif " " in line:
            k, v = line.split(" ", 1)
        else:
            continue
        out[k.strip().lower()] = v.strip().strip('"').strip("'")
    return out


def safe_yaml(text: str | None):
    if not text:
        return None
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError:
        return None


def safe_json(text: str | None):
    if not text:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


@dataclass
class Workflow:
    path: str  # repo-relative
    text: str
    data: object  # parsed YAML or None


@dataclass
class Repo:
    root: Path
    package_json_text: str | None = None
    package_json: dict | None = None
    npmrc_text: str | None = None
    npmrc: dict[str, str] = field(default_factory=dict)
    yarnrc_classic: dict[str, str] = field(default_factory=dict)
    pnpm_ws_text: str | None = None
    pnpm_ws: dict | None = None
    yarnrc_yml_text: str | None = None
    yarnrc_yml: dict | None = None
    bunfig_text: str | None = None
    bunfig: dict | None = None
    gitignore_text: str | None = None
    lockfiles: list[str] = field(default_factory=list)
    package_jsons: list[tuple[str, str, dict]] = field(default_factory=list)  # (relpath, text, data)
    workflows: list[Workflow] = field(default_factory=list)  # workflows and composite actions

    def rel(self, p: Path) -> str:
        return p.relative_to(self.root).as_posix()

    # ---- package manager -------------------------------------------------------------
    @property
    def package_manager_field(self) -> str | None:
        pm = (self.package_json or {}).get("packageManager")
        return pm if isinstance(pm, str) else None

    @property
    def manager(self) -> tuple[str, str]:
        """(name, how it was decided)."""
        pm = self.package_manager_field
        if pm:
            name = pm.split("@", 1)[0]
            if name in {"npm", "pnpm", "yarn", "bun"}:
                return name, "packageManager field"
        for lf in self.lockfiles:
            return LOCKFILES[lf], lf
        return "npm", "default (no packageManager field or lockfile)"

    @property
    def manager_major(self) -> int | None:
        pm = self.package_manager_field
        if not pm or "@" not in pm:
            return None
        m = re.match(r"\D*(\d+)", pm.split("@", 1)[1])
        return int(m.group(1)) if m else None

    @property
    def yarn_berry(self) -> bool:
        if self.yarnrc_yml_text is not None:
            return True
        major = self.manager_major
        if self.manager[0] == "yarn" and major is not None:
            return major >= 2
        lock = read_text(self.root / "yarn.lock")
        return bool(lock and "__metadata:" in lock)

    def pnpm_setting(self, key: str):
        """A pnpm setting from pnpm-workspace.yaml, then package.json's "pnpm" field. Returns (value, file)."""
        if isinstance(self.pnpm_ws, dict) and key in self.pnpm_ws:
            return self.pnpm_ws[key], "pnpm-workspace.yaml"
        pj = (self.package_json or {}).get("pnpm")
        if isinstance(pj, dict) and key in pj:
            return pj[key], "package.json"
        return None, None


def load(root: str | os.PathLike) -> Repo:
    root = Path(root).resolve()
    r = Repo(root=root)
    r.package_json_text = read_text(root / "package.json")
    pj = safe_json(r.package_json_text)
    r.package_json = pj if isinstance(pj, dict) else None
    r.npmrc_text = read_text(root / ".npmrc")
    r.npmrc = parse_npmrc(r.npmrc_text)
    r.yarnrc_classic = parse_npmrc(read_text(root / ".yarnrc"))
    r.pnpm_ws_text = read_text(root / "pnpm-workspace.yaml")
    ws = safe_yaml(r.pnpm_ws_text)
    r.pnpm_ws = ws if isinstance(ws, dict) else None
    r.yarnrc_yml_text = read_text(root / ".yarnrc.yml")
    y = safe_yaml(r.yarnrc_yml_text)
    r.yarnrc_yml = y if isinstance(y, dict) else None
    r.bunfig_text = read_text(root / "bunfig.toml")
    if r.bunfig_text:
        try:
            r.bunfig = tomllib.loads(r.bunfig_text)
        except tomllib.TOMLDecodeError:
            r.bunfig = None
    r.gitignore_text = read_text(root / ".gitignore")
    r.lockfiles = [name for name in LOCKFILES if (root / name).is_file() and not (root / name).is_symlink()]

    # Every package.json in the tree (for dependency checks), skipping vendored and build dirs.
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        if "package.json" in filenames:
            p = Path(dirpath) / "package.json"
            text = read_text(p)
            data = safe_json(text)
            if isinstance(data, dict):
                r.package_jsons.append((r.rel(p), text or "", data))

    # GitHub workflows, plus composite actions anywhere under .github/
    gh = root / ".github"
    if gh.is_dir() and not gh.is_symlink():
        for dirpath, dirnames, filenames in os.walk(gh, followlinks=False):
            d = Path(dirpath)
            in_workflows = d == gh / "workflows"
            for f in sorted(filenames):
                if not f.endswith((".yml", ".yaml")):
                    continue
                if in_workflows or f in {"action.yml", "action.yaml"}:
                    p = d / f
                    text = read_text(p)
                    if text is not None:
                        r.workflows.append(Workflow(r.rel(p), text, safe_yaml(text)))
    for f in ("action.yml", "action.yaml"):
        text = read_text(root / f)
        if text is not None:
            r.workflows.append(Workflow(f, text, safe_yaml(text)))
    return r
