# Knowledge: Debugging Techniques

---
domain: debugging
relates-to: [code-review]
---

## Entry: Reproduce deterministically first

```yaml
id: reproduce-first
importance: 0.95
tags: [reproduce, method, first-step]
connects-to: [bisect, read-the-stack-trace]
```

Before changing anything, get a reliable repro: the exact command, inputs, env,
and the precise error. A bug you can't reproduce, you can't confirm you fixed.
If it's intermittent, find what makes it deterministic (seed the RNG, pin the
clock, fix ordering, single-thread it) — flakiness is itself a clue (timing,
shared state, uninitialized data).

## Entry: Read the stack trace top-down to your code

```yaml
id: read-the-stack-trace
importance: 0.9
tags: [stack-trace, triage]
connects-to: [reproduce-first]
```

The exception type + message says *what*; the **topmost in-project frame** says
*where*. Ignore framework frames at first. The line raising isn't always the
line at fault — trace the bad value back to where it was produced. `grep` the
error string; it's often a literal in the codebase.

## Entry: Binary-search the cause (bisect)

```yaml
id: bisect
importance: 0.85
tags: [bisect, isolation, git]
connects-to: [reproduce-first, minimal-repro]
```

Halve the search space repeatedly. In code: comment out / short-circuit halves
until the failure flips. In history: `git bisect` between a known-good and
known-bad commit to find the introducing change. In data: shrink the input until
removing one more thing makes the bug vanish.

## Entry: Make the invisible visible

```yaml
id: instrument
importance: 0.8
tags: [logging, observability, hypothesis]
connects-to: [bisect]
```

When reasoning stalls, add temporary instrumentation: print/log the suspect
values at the boundary right before the failure, assert invariants you believe
hold, or step a debugger. Confirm the actual state vs your mental model — bugs
live in that gap. Remove temporary output before finishing.

## Entry: Common root causes to check early

```yaml
id: usual-suspects
importance: 0.75
tags: [checklist, root-cause]
connects-to: [read-the-stack-trace]
```

State/order dependence, off-by-one, null/None/empty, type coercion, stale cache,
wrong scope/shadowing, uninitialized or mutated shared data, environment/config
drift (works locally, not in CI), and "the error is in the layer below the one
you're staring at." Check your assumptions about *which code is actually running*
(right version? right file? import shadowing?).

## Entry: Fix the cause, then prove it

```yaml
id: prove-the-fix
importance: 0.85
tags: [verify, regression-test]
connects-to: [reproduce-first]
```

Fix the root cause, not the symptom. Then re-run the original repro to confirm it
passes, and run the surrounding tests for regressions. Add a test that fails
without the fix and passes with it, so the bug can't silently return.
