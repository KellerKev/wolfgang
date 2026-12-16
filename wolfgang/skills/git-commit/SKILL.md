---
name: git-commit
description: >-
  Stage and create a well-formed git commit (and optionally a branch/PR). Use
  when the user asks to commit, save changes to git, or open a PR.
  Triggers: commit, git commit, stage changes, make a commit, open a PR, create a branch
allowed-tools:
  - bash
  - read
---

# Git Commit

## Workflow

1. **Review what you're committing.** `git status` and `git diff` (+ staged).
   Never blind-commit; confirm only the intended changes are included.
2. **Don't commit secrets or junk** — no `.env`, keys, build artifacts, or large
   binaries. Check against `.gitignore`.
3. **Branch first if on the default branch** (`main`/`master`).
4. **Message**: a concise imperative subject (~50 chars) explaining *why*, then
   a short body if the change isn't obvious. Match the repo's existing style.
5. Stage deliberately (`git add <paths>`, not always `-A`) and commit. Only
   push when the user asks.

Don't run interactive git (`-i`); don't `git push --force` to shared branches.
