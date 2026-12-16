---
name: refactor
description: >-
  Restructure existing code without changing its behavior (extract, rename,
  simplify, de-duplicate). Use when the user asks to refactor, clean up, or
  simplify code.
  Triggers: refactor, clean up, restructure, simplify, extract, rename, de-duplicate, tidy up
allowed-tools:
  - read
  - edit
  - write
  - glob
  - grep
  - bash
requires:
  - code-review
  - writing-tests
---

# Refactor

Behavior-preserving change. The safety net is tests + review.

## Workflow

1. **Pin behavior first.** Ensure there are tests covering the code you'll touch
   (load the `writing-tests` skill if you need to add some) and that they pass —
   this is your before/after oracle.
2. **One transformation at a time** — extract a function, rename, inline,
   de-duplicate. Keep each step small and run the tests after each.
3. **Don't change behavior.** No new features or bug fixes mixed in; if you spot
   a bug, note it separately.
4. **Review the result** using the `code-review` skill's checklist before
   finishing.
5. Verify the full suite is green and summarize what moved and why.
