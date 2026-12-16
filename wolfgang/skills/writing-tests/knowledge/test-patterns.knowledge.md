# Knowledge: Test patterns

---
domain: writing-tests
relates-to: [debugging, code-review]
---

## Entry: Test behavior, not implementation

```yaml
id: behavior-not-impl
importance: 0.9
tags: [testing, design, brittleness]
connects-to: [cases-that-matter]
```

Assert on observable behavior — inputs → outputs/effects — through the public surface,
not private internals. Tests coupled to implementation detail (private methods, exact
call order, internal data shapes) break on every refactor without catching real bugs.
A good test reads as a small spec: given this input/state, the function does X. Mock at
true boundaries (network, clock, filesystem) — not your own internals.

## Entry: Cover the cases that matter

```yaml
id: cases-that-matter
importance: 0.9
tags: [testing, coverage, edge-cases, boundaries]
connects-to: [behavior-not-impl]
```

For each unit cover: the **happy path**, **boundaries** (empty, single, max, zero,
negative, off-by-one limits), and **error paths** (invalid input, exceptions, timeouts).
Coverage percentage is a weak proxy — one assertion per meaningful behavior beats many
that re-test the same line. When fixing a bug, first add a test that **reproduces** it
(fails before the fix, passes after) — that's the regression guard.

## Entry: Keep tests isolated and deterministic

```yaml
id: isolated-deterministic
importance: 0.85
tags: [testing, isolation, flaky, fixtures]
connects-to: [cases-that-matter]
```

Each test sets up its own state and cleans up — no order dependence, no shared mutable
globals, no leaking files/DB rows between tests (use fixtures/temp dirs). Eliminate
nondeterminism: inject the clock and randomness rather than calling `now()`/`random()`,
avoid real network/sleep. A flaky test is worse than no test — it trains people to
ignore red. Fast + isolated tests get run; slow + coupled ones rot.

## Entry: Match the project's conventions

```yaml
id: match-conventions
importance: 0.8
tags: [testing, conventions, tooling]
connects-to: [isolated-deterministic]
```

Read an existing test first: framework (pytest/jest/go test/…), file layout
(`tests/` vs co-located), naming, fixtures/factories, and how the suite is run. Match
it exactly — a new test that doesn't fit the runner or style is friction. Then actually
run the suite (the project's command, e.g. `pixi run test`) and confirm your new tests
pass and you didn't break others.
