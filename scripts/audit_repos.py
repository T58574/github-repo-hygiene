#!/usr/bin/env python3
"""Read-only GitHub repository hygiene auditor using the `gh` CLI."""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

SUSPICIOUS_PATHS = re.compile(
    r"(\.env($|\.)|secret|token|credential|id_rsa|\.pem$|\.key$|\.p12$|\.jks$|"
    r"cookies|session|auth\.json|service[_-]?account|"
    r"node_modules/|venv/|\.venv/|site-packages/|__pycache__/|target/(debug|release)/|\.next/|"
    r"\.exe$|\.dll$|\.so$|\.zip$|\.rar$|\.7z$|\.apk$|\.aab$|"
    r"\.mp4$|\.mkv$|\.mov$|\.mp3$|\.wav$|\.gguf$|\.safetensors$|\.pt$|\.onnx$|\.db$|\.sqlite$|"
    r"GEMINI\.md|AGENTS\.md|CLAUDE\.md|\.agents?/|\.claude/|\.ai_docs/|\.playwright-mcp/)",
    re.IGNORECASE,
)

LEAK_REGEX = re.compile(
    r"(C:\\Users\\[^\s\"'\\<>]+|C:/Users/[^\s\"'/<>]+|/Users/[^\s\"'/<>]+|/home/[^\s\"'/<>]+|"
    r"AIza[0-9A-Za-z\-_]{35}|ghp_[0-9A-Za-z]{36}|gho_[0-9A-Za-z]{36}|"
    r"sk-[0-9A-Za-z\-_]{20,}|[0-9]{8,10}:[A-Za-z0-9_-]{35}|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|"
    r"192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+)",
    re.IGNORECASE,
)

LOCKFILES = {
    "package-lock.json",
    "cargo.lock",
    "yarn.lock",
    "pnpm-lock.yaml",
    "pubspec.lock",
    "poetry.lock",
}


def gh_api(endpoint: str, paginate: bool = False) -> tuple[Any, str | None]:
    cmd = ["gh", "api"]
    if paginate:
        cmd.append("--paginate")
    cmd.append(endpoint)
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        return None, proc.stderr.strip()
    try:
        return json.loads(proc.stdout), None
    except json.JSONDecodeError:
        return proc.stdout, None


def detect_owner() -> str:
    data, err = gh_api("user")
    if err or not isinstance(data, dict) or "login" not in data:
        raise RuntimeError(f"Could not detect gh login (check `gh auth status`): {err}")
    return data["login"]


def list_owner_repos(visibility: str | None) -> list[str]:
    ep = "user/repos?affiliation=owner&per_page=100"
    if visibility:
        ep += f"&visibility={visibility}"
    proc = subprocess.run(
        ["gh", "api", "--paginate", ep, "--jq", ".[].name"],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Failed listing repos: {proc.stderr.strip()}")
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def redact_match(match: str) -> str:
    if (
        match.startswith(("AIza", "ghp_", "gho_", "sk-", "-----BEGIN"))
        or (":" in match and len(match) > 35 and match.split(":", 1)[0].isdigit())
    ):
        return f"<SECRET:{match[:8]}...>"
    return match


def audit_repo(owner: str, repo: str, scan_files_limit: int) -> dict[str, Any]:
    res: dict[str, Any] = {"repo": repo}
    info, err = gh_api(f"repos/{owner}/{repo}")
    if err or not isinstance(info, dict):
        res["error"] = err
        return res

    branch = info.get("default_branch", "main")
    res.update(
        {
            "visibility": info.get("visibility"),
            "private": info.get("private"),
            "archived": info.get("archived"),
            "fork": info.get("fork"),
            "default_branch": branch,
            "size_kb": info.get("size", 0),
            "description": info.get("description"),
            "license": (info.get("license") or {}).get("spdx_id"),
            "pushed_at": info.get("pushed_at"),
        }
    )

    langs, _ = gh_api(f"repos/{owner}/{repo}/languages")
    res["languages"] = langs if isinstance(langs, dict) else {}

    commits, _ = gh_api(f"repos/{owner}/{repo}/commits?per_page=100")
    if isinstance(commits, list):
        authors: set[tuple[str, str]] = set()
        msgs: list[str] = []
        for c in commits:
            cm = c.get("commit") or {}
            a = cm.get("author") or {}
            authors.add((a.get("name", ""), a.get("email", "")))
            msgs.append((cm.get("message") or "").splitlines()[0][:100])
        res["commit_count_sample"] = len(commits)
        res["authors"] = sorted([f"{n} <{e}>" for n, e in authors])
        res["recent_commits"] = msgs[:10]
    else:
        res["commit_count_sample"] = 0
        res["authors"] = []
        res["recent_commits"] = []

    tree_data, _ = gh_api(f"repos/{owner}/{repo}/git/trees/{branch}?recursive=1")
    blobs: list[tuple[str, int]] = []
    if isinstance(tree_data, dict) and "tree" in tree_data:
        res["tree_truncated"] = tree_data.get("truncated", False)
        for item in tree_data["tree"]:
            if item.get("type") == "blob":
                blobs.append((item["path"], item.get("size", 0)))

    res["file_count"] = len(blobs)
    res["top_level"] = sorted({p.split("/")[0] for p, _ in blobs})[:30]
    res["largest_files"] = [
        [p, round(s / 1024, 1)] for p, s in sorted(blobs, key=lambda x: -x[1])[:6]
    ]

    susp = [[p, round(s / 1024, 1)] for p, s in blobs if SUSPICIOUS_PATHS.search(p)]
    res["suspicious_count"] = len(susp)
    res["suspicious_sample"] = susp[:15]

    paths_lower = {p.lower(): p for p, _ in blobs}
    res["has_readme"] = "readme.md" in paths_lower
    res["has_gitignore"] = ".gitignore" in paths_lower
    res["has_license_file"] = any(k in paths_lower for k in ("license", "license.md", "license.txt"))
    res["workflows"] = [p for p, _ in blobs if p.startswith(".github/workflows/")]
    res["has_tests"] = any(
        re.search(r"(^|/)(test|tests|__tests__|spec)(/|$)|_test\.|\.test\.", p, re.I)
        for p, _ in blobs
    )

    if res["has_readme"]:
        rdata, _ = gh_api(f"repos/{owner}/{repo}/contents/{paths_lower['readme.md']}")
        if isinstance(rdata, dict) and rdata.get("content"):
            text = base64.b64decode(rdata["content"]).decode("utf-8", errors="replace")
            res["readme_head"] = [ln.strip()[:140] for ln in text.splitlines() if ln.strip()][:5]

    candidates = []
    for p, s in blobs:
        if s > 150_000:
            continue
        pl = p.lower()
        name = Path(pl).name
        if name in LOCKFILES or "node_modules/" in pl or "site-packages/" in pl:
            continue
        if (
            ".env" in pl
            or "config" in pl
            or "secret" in pl
            or pl.startswith(".github/workflows/")
            or pl in ("readme.md", "package.json", "cargo.toml", "go.mod", "wails.json", "pubspec.yaml")
        ):
            candidates.append(p)

    leaks: list[dict[str, Any]] = []
    for fp in candidates[:scan_files_limit]:
        fdata, _ = gh_api(f"repos/{owner}/{repo}/contents/{fp}")
        if isinstance(fdata, dict) and fdata.get("content"):
            txt = base64.b64decode(fdata["content"]).decode("utf-8", errors="replace")
            matches = LEAK_REGEX.findall(txt)
            if matches:
                leaks.append({"file": fp, "matches": sorted({redact_match(m) for m in matches})[:6]})
    res["leaks_sample"] = leaks
    return res


def print_summary(results: list[dict[str, Any]]) -> None:
    for r in results:
        print("=" * 72)
        if "error" in r:
            print(f"{r['repo']} | ERROR: {r['error']}")
            continue
        print(
            f"{r['repo']} ({r.get('visibility')}) | {r.get('size_kb')} KB | "
            f"files={r.get('file_count')} | commits>={r.get('commit_count_sample')} | "
            f"branch={r.get('default_branch')} | license={r.get('license')}"
        )
        print(f"  desc: {r.get('description')}")
        print(f"  authors: {r.get('authors')}")
        print(f"  commits: {r.get('recent_commits')[:5]}")
        print(f"  workflows: {r.get('workflows')}")
        print(f"  largest: {r.get('largest_files')[:4]}")
        print(f"  suspicious({r.get('suspicious_count')}): {r.get('suspicious_sample')[:6]}")
        if r.get("leaks_sample"):
            print(f"  LEAKS: {r['leaks_sample']}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only GitHub repo hygiene auditor via gh CLI.")
    parser.add_argument("repos", nargs="*", help="Explicit repository names to audit.")
    parser.add_argument("--owner", help="GitHub owner/user (defaults to active `gh` login).")
    parser.add_argument("--all-private", action="store_true", help="Audit all owned private repositories.")
    parser.add_argument("--all", action="store_true", help="Audit all owned repositories.")
    parser.add_argument("--exclude", nargs="*", default=[], help="Repository names to skip.")
    parser.add_argument("--workers", type=int, default=5, help="Parallel API workers (default: 5).")
    parser.add_argument("--scan-limit", type=int, default=12, help="Max files sampled for leaks per repo.")
    parser.add_argument("--out", type=Path, help="Optional JSON output path.")
    args = parser.parse_args()

    owner = args.owner or detect_owner()
    targets: list[str] = list(args.repos)
    if args.all_private:
        targets.extend(list_owner_repos("private"))
    elif args.all:
        targets.extend(list_owner_repos(None))

    excluded = set(args.exclude)
    seen: set[str] = set()
    unique_targets = []
    for r in targets:
        if r not in excluded and r not in seen:
            seen.add(r)
            unique_targets.append(r)

    if not unique_targets:
        parser.error("Specify repository names, --all-private, or --all.")

    results: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = [ex.submit(audit_repo, owner, r, args.scan_limit) for r in unique_targets]
        for f in futs:
            results.append(f.result())

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"Wrote audit JSON ({len(results)} repos) -> {args.out}", file=sys.stderr)

    print_summary(results)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
