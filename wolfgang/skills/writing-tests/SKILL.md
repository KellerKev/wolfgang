---
name: writing-tests
description: >-
  Write or extend automated tests for code. Use when the user asks to add
  tests, improve coverage, or write a test for a function/bug.
  Triggers: test, write tests, add tests, unit test, integration test, improve coverage, test this
allowed-tools:
  - read
  - write
  - edit
  - glob
  - grep
  - bash
---

# Writing Tests

## Workflow

1. **Find the conventions.** Locate the existing test suite and copy its style:
   framework, file layout/naming, fixtures, how a single test is run.
2. **Target behavior, not implementation.** Test public behavior and contracts
   so the tests survive refactors.
3. **Cover the cases that matter:** the happy path, boundaries, error/empty
   inputs, and — for a bug fix — a test that fails before the fix and passes
   after.
4. **Keep tests isolated and offline** — no real network/DB/clock; use temp
   dirs and fakes. Each test asserts one thing with a clear name.
5. **Run them.** Confirm new tests pass and the whole suite is still green;
   paste the result.

Prefer a few precise tests over many shallow ones.
