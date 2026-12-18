# github-repo-hygiene

An Antigravity agent skill and CLI toolkit for auditing, classifying, sanitizing, rebranding, and safely preparing GitHub repositories for open-source publication or clean private archiving.

## Contents

- `SKILL.md`: Structured runbook with explicit safety gates (rollback bundles, CI/CD deploy checks, history sanitization, pre-push verification, and explicit public release confirmation).
- `scripts/audit_repos.py`: Read-only parallel repository auditor using the `gh` CLI (metadata, commit authors, suspicious binaries/vendored files, workflow detection, and redacted secret sampling).
- `scripts/verify_clean.py`: Pre-push verification gate that scans cleaned local Git repositories (and their full commit history) for author consistency, forbidden artifacts, secrets, custom denylist terms, and hardcoded machine paths.

## Requirements

- Python `3.10+` (standard library only)
- Git and [GitHub CLI (`gh`)](https://cli.github.com/) authenticated with `repo` scope
- [`git-filter-repo`](https://github.com/newren/git-filter-repo) for selective history cleanup

## Installation

### Global Antigravity Skill

```bash
git clone https://github.com/T58574/github-repo-hygiene.git ~/.gemini/config/skills/github-repo-hygiene
```

### Project-Local Skill

```bash
git clone https://github.com/T58574/github-repo-hygiene.git .agents/skills/github-repo-hygiene
```

## Standalone Script Usage

### 1. Audit Repositories (Read-Only)

```bash
# Audit all private repositories except protected ones
python3 scripts/audit_repos.py --all-private --exclude prod-infra client-bot --out /tmp/audit.json

# Audit specific repositories
python3 scripts/audit_repos.py repo-one repo-two
```

### 2. Verify Cleaned Clones Before Pushing

```bash
python3 scripts/verify_clean.py /path/to/work \
  --author "Handle <12345+Handle@users.noreply.github.com>" \
  --public repo-one repo-two \
  --private client-repo \
  --deny-regex "oldhandle|old@email\.example"
```

Exits with `0` only if all repositories pass every check.

## License

MIT. See [LICENSE](LICENSE).
