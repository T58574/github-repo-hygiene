#!/usr/bin/env python3
"""Pre-push hygiene verification gate for cleaned local Git repositories."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

FORBIDDEN_PATHS = re.compile(
    r"(^|/)(GEMINI\.md|AGENTS\.md|CLAUDE\.md|instructions_CLAUDE\.md|"
    r"\.agents?|\.claude|\.ai_docs|\.nexus|\.playwright-mcp|"
    r"node_modules|tts_env|\.venv|venv|site-packages|\.next|0xdocs)(/|$)|"
    r"\.(exe|dll|db|sqlite|pyc|pem|key|p12|jks)$|(^|/)\.env(\.production|\.local)?$",
    re.IGNORECASE,
)

SECRET_PAT = re.compile(
    r"(AIza[0-9A-Za-z\-_]{35}|ghp_[0-9A-Za-z]{36}|gho_[0-9A-Za-z]{36}|"
    r"sk-[0-9A-Za-z\-_]{24,}|[0-9]{8,10}:[A-Za-z0-9_-]{35}|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----)",
    re.IGNORECASE,
)

LOCAL_PATH_PAT = re.compile(
    r"(C:\\Users\\[^\s\"'\\<>]+|C:/Users/[^\s\"'/<>]+|/Users/[^\s\"'/<>]+|/home/[^\s\"'/<>]+)",
    re.IGNORECASE,
)


def git_lines(repo_dir: Path, args: list[str]) -> list[str]:
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), *args],
        capture_output=True,
        text=True,
        errors="ignore",
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed in {repo_dir}: {proc.stderr.strip()}")
    return proc.stdout.splitlines()


def detect_expected_author() -> str:
    name = subprocess.run(["git", "config", "--global", "user.name"], capture_output=True, text=True).stdout.strip()
    email = subprocess.run(["git", "config", "--global", "user.email"], capture_output=True, text=True).stdout.strip()
    if not name or not email:
        raise RuntimeError("Pass --author or set global git user.name and user.email.")
    return f"{name} <{email}>"


def verify_repo(
    repo_dir: Path,
    expected_author: str,
    is_public: bool,
    extra_leak_pat: re.Pattern[str] | None,
    allow_local_path_files: set[str],
    skip_history_diff: bool,
) -> list[str]:
    issues: list[str] = []

    if not (repo_dir / ".git").exists():
        return ["NOT A GIT REPOSITORY"]

    authors = set(git_lines(repo_dir, ["log", "--all", "--format=%an <%ae>"]))
    if authors != {expected_author}:
        issues.append(f"BAD AUTHORS: {sorted(authors)} (expected {expected_author})")

    hist_files = {
        f for f in git_lines(repo_dir, ["log", "--all", "--pretty=format:", "--name-only"]) if f.strip()
    }
    bad_files = sorted(f for f in hist_files if FORBIDDEN_PATHS.search(f))
    if bad_files:
        issues.append(f"FORBIDDEN FILES IN HISTORY: {bad_files[:8]}")

    if not (repo_dir / "README.md").exists():
        issues.append("MISSING README.md")
    if is_public and not (repo_dir / "LICENSE").exists():
        issues.append("MISSING LICENSE")

    if is_public and not skip_history_diff:
        diff_proc = subprocess.run(
            ["git", "-C", str(repo_dir), "log", "--all", "-p"],
            capture_output=True,
            text=True,
            errors="ignore",
        )
        sec_hits = sorted(set(SECRET_PAT.findall(diff_proc.stdout)))
        if sec_hits:
            issues.append(f"SECRETS IN HISTORY: {[h[:10] + '...' for h in sec_hits[:5]]}")
        if extra_leak_pat:
            extra_hits = sorted(set(extra_leak_pat.findall(diff_proc.stdout)))
            if extra_hits:
                issues.append(f"CUSTOM DENYLIST IN HISTORY: {extra_hits[:8]}")

    path_hits: list[tuple[str, list[str]]] = []
    wt_secrets: list[str] = []
    tracked_files = [f for f in git_lines(repo_dir, ["ls-files"]) if f.strip()]
    for rel in tracked_files:
        p = repo_dir / rel
        if not p.is_file() or p.stat().st_size > 1_000_000:
            continue
        txt = p.read_text(errors="ignore")
        if SECRET_PAT.search(txt):
            wt_secrets.append(rel)
        if extra_leak_pat and extra_leak_pat.search(txt):
            issues.append(f"CUSTOM DENYLIST IN {rel}")
        if rel not in allow_local_path_files:
            m = LOCAL_PATH_PAT.findall(txt)
            if m:
                path_hits.append((rel, sorted(set(m))[:3]))

    if wt_secrets:
        issues.append(f"SECRETS IN WORKTREE FILES: {wt_secrets[:6]}")
    if path_hits:
        issues.append(f"LOCAL PATHS IN WORKTREE: {path_hits[:5]}")

    return issues


def main() -> int:
    parser = argparse.ArgumentParser(description="Pre-push hygiene verification gate for cleaned repos.")
    parser.add_argument("root", type=Path, help="Parent directory containing cloned repos (or a single repo path).")
    parser.add_argument("--author", help="Expected git author 'Name <email>' (defaults to global git config).")
    parser.add_argument("--public", nargs="*", default=[], help="Subdirectory names intended for Public release.")
    parser.add_argument("--private", nargs="*", default=[], help="Subdirectory names staying Private.")
    parser.add_argument("--deny-regex", help="Optional extra regex for old handles, emails, or client terms.")
    parser.add_argument(
        "--allow-local-path",
        nargs="*",
        default=[],
        help="Relative file paths allowed to mention C:\\Users or /Users (e.g. sanitizer unit tests).",
    )
    parser.add_argument("--skip-history-diff", action="store_true", help="Skip scanning full git log -p.")
    args = parser.parse_args()

    expected_author = args.author or detect_expected_author()
    extra_pat = re.compile(args.deny_regex, re.IGNORECASE) if args.deny_regex else None
    allow_set = set(args.allow_local_path)

    targets: list[tuple[Path, bool]] = []
    if (args.root / ".git").exists() and not args.public and not args.private:
        targets.append((args.root, True))
    else:
        for name in args.public:
            targets.append((args.root / name, True))
        for name in args.private:
            targets.append((args.root / name, False))

    if not targets:
        parser.error("Provide a single repo path or specify --public / --private repo names under root.")

    failed = False
    for repo_dir, is_pub in targets:
        issues = verify_repo(repo_dir, expected_author, is_pub, extra_pat, allow_set, args.skip_history_diff)
        git_kb = (
            sum(f.stat().st_size for f in (repo_dir / ".git").rglob("*") if f.is_file()) // 1024
            if (repo_dir / ".git").exists()
            else 0
        )
        commits = len(git_lines(repo_dir, ["log", "--all", "--oneline"])) if (repo_dir / ".git").exists() else 0
        status = "PASS" if not issues else "FAIL"
        if issues:
            failed = True
        vis = "public " if is_pub else "private"
        print(
            f"[{status}] {repo_dir.name:22s} ({vis}) | commits={commits:2d} | .git={git_kb:5d} KB | "
            f"{'; '.join(issues) if issues else 'clean'}"
        )

    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
