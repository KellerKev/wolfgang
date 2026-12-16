---
name: code-review
description: >-
  Review a code change (the current diff or specified files) for correctness
  bugs and quality issues. Use when the user asks to review code, check a diff,
  find bugs before committing, or assess a PR.
  Triggers: code review, review this diff, review my changes, PR review, find bugs, correctness, code quality
allowed-tools:
  - read
  - glob
  - grep
  - bash
---

# Code Review

Review changed code rigorously. Prefer the actual diff over assumptions.

## Workflow

1. Get the change. If in a git repo: `git diff` (unstaged) and
   `git diff --staged`; for a branch, `git diff main...HEAD`. Otherwise read the
   files the user named.
2. Read enough surrounding context to judge correctness — callers, types,
   error paths — not just the changed lines.
3. Look for, in priority order:
   - **Correctness**: logic errors, off-by-one, null/None, wrong async/await,
     unhandled errors, race conditions, resource leaks.
   - **Security**: injection, path traversal, secrets, unsafe deserialization.
   - **Tests**: is the new behavior covered? Do existing tests still hold?
   - **Quality**: dead code, duplication, naming, unnecessary complexity.
4. For each finding give: file:line, what's wrong, why it matters, and a
   concrete fix. Mark severity (bug / risk / nit). Don't invent issues — if the
   change is clean, say so.

Keep the report skimmable: group by severity, lead with the must-fix items.
