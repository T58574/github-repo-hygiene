---
name: github-repo-hygiene
description: >-
  Audit, classify, sanitize, rebrand, and safely prepare GitHub repositories for
  open-source publication or clean private archiving. Use when the user asks to
  clean up GitHub repos, audit commit history for secrets/PII/bloat, rename repos,
  rewrite READMEs, consolidate duplicate repos, or prepare private repos for public release.
---

# GitHub Repository Hygiene

Runbook for turning messy private repositories into clean open-source or compact private repositories via `gh` CLI and `git`, without leaking secrets, PII, or triggering unintended production deploys.

## Phase 1: Read-Only Discovery & Classification

Never clone or modify remotes before mapping scope.

1. Run [scripts/audit_repos.py](./scripts/audit_repos.py) against the target repos (or `--all-private --exclude <protected-repos>`):
   ```bash
   python3 scripts/audit_repos.py --all-private --exclude repo-a repo-b --out /tmp/repo-audit.json
   ```
   Check `gh auth status` first to verify token scopes (note whether `delete_repo` is present; never promise automated deletion without it).
2. Inspect flagged files before classifying:
   - Secrets & PII: `.env*`, service account JSONs, SQLite/DB dumps, browser profiles (`Cookies`, `Trust Tokens`), hardcoded tokens, phones, emails, legal entity names, tax IDs.
   - Bloat & vendoring: committed `node_modules/`, `.venv/`/`site-packages/`, `build/`, `dist/`, `.next/`, `target/`, `.exe`/`.dll`/`.apk`, or full vendored third-party repos.
   - Identity & clutter: mixed/old git authors, machine paths (`C:\Users\...`, `/home/...`, `/Users/...`), agent files (`GEMINI.md`, `AGENTS.md`, `CLAUDE.md`, `.agent*/`, `.claude/`, `.ai_docs/`), business/monetization docs, stale `ARCHIVE` descriptions.
   - Duplicates: multiple iterations of the same project (keep the newest, mark old ones for manual deletion).
3. Present a concise decision table sorted by verdict:
   - **Public ready**: clean history, add `LICENSE`/description/README polish.
   - **Clean / Squash -> Public**: real project with messy history, mixed authors, binaries, or agent clutter.
   - **Keep Private (compact)**: client/commercial projects or active production repos.
   - **Delete**: vendored third-party dumps, superseded duplicates, zero-value stubs.
   Propose lowercase `kebab-case` names derived from each project's domain (avoid generic placeholders and cliché prefixes).

## Gate 1: Explicit Approval & Rollback Bundles

Before any destructive operation (`git-filter-repo`, orphan squash, `git push --force`, `gh repo rename`, visibility change):

1. Get explicit user approval naming the exact repo list, blast radius (`force-push`, renames, Private vs Public), and rollback path.
2. Clone targets into a scratch working directory and create full rollback bundles **first**:
   ```bash
   git -C "$WORK/$REPO" bundle create "$BACKUPS/$REPO.bundle" --all
   ```
3. Never flip visibility to `public` during cleanup. Perform all rewrites and pushes while repos remain `private`, unless the user explicitly approved immediate publication for specific repos.

## Gate 2: CI/CD Deploy Check

Before force-pushing any repo containing `.github/workflows/`:

1. Read every workflow file. Look for `on: push` triggers that SSH/rsync/deploy to live servers.
2. For open-source public repos: delete personal VPS deploy workflows (keep build/test CI workflows).
3. For private production repos: switch live deploy workflows to `workflow_dispatch:` or include `[skip ci]` in the commit message so history rewrites never trigger unintended production deploys.

## Phase 2: Sanitization Strategy

Choose the least destructive rewrite that satisfies hygiene:

- **Preserve clean history** (when commits are clean and author identity is uniform):
  - Purge forbidden paths (`AGENTS.md`, business docs, build caches) with `git-filter-repo --force --invert-paths --path ...`.
  - Sanitize stray local paths in assets with `git-filter-repo --force --replace-text ...`.
  - Add a clean commit for `LICENSE` and updated `README.md`.
- **Orphan squash** (when history has mixed/old authors, secrets, committed binaries, vendored repos, or noisy commits):
  - Remove junk, binaries, agent files, DBs, and secrets from the worktree.
  - Sanitize hardcoded local paths, personal handles, and real client/company PII in source/config/test files without breaking imports or package names.
  - Reset to a single clean commit under the user's canonical public handle and GitHub noreply email:
    ```bash
    git checkout --orphan clean_main
    git add -A
    git commit -m "feat: initial release of <ProjectName>"
    git branch -M clean_main main
    git for-each-ref --format='%(refname)' refs/remotes/ | xargs -r -n1 git update-ref -d
    git reflog expire --expire=now --all
    git gc --prune=now --aggressive
    ```
  - Re-add `origin` remote pointing to the repo URL.
- **README & Metadata**:
  - Ground every `README.md` in observed code, manifests (`package.json`, `Cargo.toml`, `go.mod`, `requirements.txt`, `pubspec.yaml`), and actual commands. Never invent flags or features.
  - Avoid emoji header walls, badge spam, and stale `ARCHIVE` markers.
  - Never rename internal crate/module/package identifiers unless build and tests are verified afterwards.
  - Never bypass pre-commit hooks (`--no-verify`). If a hook blocks a commit, locate and remove the real leak.

## Gate 3: Pre-Push Verification

Run [scripts/verify_clean.py](./scripts/verify_clean.py) across every modified clone before pushing:

```bash
python3 scripts/verify_clean.py "$WORK" \
  --author "YourHandle <id+YourHandle@users.noreply.github.com>" \
  --public repo1 repo2 \
  --private client-repo
```

1. **Zero failures required**: uniform git author across full history, zero forbidden files/binaries/agent files, zero secret/token/local-path hits, `LICENSE` + `README.md` present on all public candidates.
2. **Code verification**: for any repo where source code or tests were edited (not just docs), run the nearest available check (`go vet ./... && go test ./...`, `python3 -m py_compile` / `pytest`, `npm run typecheck` / `tsc --noEmit`) before squashing and pushing.
3. For binary sample assets (e.g. `stamp*.png`, `signature*.png`), visually inspect them before publishing to confirm they are synthetic placeholders.

## Phase 3: Push, Rename & Publish

1. Push cleaned `main` branch (`git push --force origin main`).
2. Update default branch (e.g. `master` -> `main`), description, and repo name via `gh api -X PATCH repos/<owner>/<old> -f name=<new> -f default_branch=main -f description="..."`.
3. Remove stale remote branches (after default branch switch) and stale tags.
4. Re-verify live remote state via `gh api`: visibility, default branch, commit count, and remote commit authors.
5. **Gate 4 (Public Flip)**: Change visibility to `public` (`gh repo edit <owner>/<repo> --visibility public --accept-visibility-change-consequences`) only after explicit user confirmation. Optionally add GitHub topics (`gh repo edit --add-topic ...`).
6. Report any real secrets discovered during scrubbing so the user can rotate them upstream, and remind the user where local rollback bundles live.
