# Knowledge: Git commit craft

---
domain: git-commit
relates-to: [code-review]
---

## Entry: Commit message anatomy

```yaml
id: message-anatomy
importance: 0.9
tags: [git, commit, message, convention]
connects-to: [scope-the-commit]
```

A good message: a **concise imperative subject** (~50 chars, "Add X", not "Added X"
/ "Adds X"), a blank line, then a body that explains **why** (intent, trade-offs,
context) — the diff already shows *what*. Wrap the body ~72 cols. If the repo uses
Conventional Commits (`feat:`/`fix:`/`docs:`/`refactor:`/`test:`/`chore:`), match it —
check recent `git log` for the house style before inventing one.

## Entry: Scope the commit — stage deliberately

```yaml
id: scope-the-commit
importance: 0.85
tags: [git, staging, atomic, hygiene]
connects-to: [message-anatomy]
```

One commit = one logical change. Run `git status` and `git diff` first, then stage
intentionally (`git add <paths>` or `-p` for hunks) rather than `git add -A` sweeping
unrelated edits, build artifacts, or stray debug prints. If the working tree mixes two
changes, split them into separate commits. Don't commit generated files,
`.env`/secrets, or large binaries.

## Entry: Never commit secrets

```yaml
id: no-secrets
importance: 0.95
tags: [git, security, secrets, hygiene]
connects-to: [scope-the-commit]
```

Before committing, scan the diff for API keys, tokens, passwords, private keys, and
connection strings (`git diff --cached`). A secret committed once lives in history
even if deleted later — it must be rotated, not just removed. Prefer `.gitignore` +
env vars / a secrets manager. When in doubt, ask before committing.

## Entry: Branch first; never force-push shared branches

```yaml
id: branch-safety
importance: 0.85
tags: [git, branch, pr, safety]
connects-to: [message-anatomy]
```

If you're on `main`/`master` (or any protected/shared branch), create a feature branch
before committing significant work. `--force` (or `--force-with-lease`) is only ever
acceptable on a branch you alone own — never on a shared branch. For a PR: push the
branch, open with a clear title + body describing intent and how it was verified.
