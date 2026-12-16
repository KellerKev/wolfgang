---
name: debugging
description: >-
  Systematically diagnose a bug, failing test, or unexpected behavior. Use when
  the user reports an error, a crash, a stack trace, a failing test, or
  "X doesn't work".
  Triggers: bug, failing test, crash, error, stack trace, why is this broken, doesn't work, unexpected behavior
allowed-tools:
  - read
  - glob
  - grep
  - bash
---

# Debugging

Find the root cause before changing anything. Resist guess-and-check.

## Workflow

1. **Reproduce.** Run the failing command/test and capture the exact error and
   stack trace. If you can't reproduce it, get the steps from the user.
2. **Locate.** Read the top in-project frame of the trace; grep for the error
   message and the symbols involved. Form one concrete hypothesis.
3. **Confirm the hypothesis** with evidence — read the code path, add a
   temporary print/log if needed, inspect inputs at the failure point. Don't
   fix until the cause is proven.
4. **Fix the cause, not the symptom.** Make the minimal change.
5. **Verify** the original reproduction now passes, and run the surrounding
   tests to check for regressions. Remove any temporary debug output.
6. Summarize: root cause in one sentence, the fix, and how you verified it.
