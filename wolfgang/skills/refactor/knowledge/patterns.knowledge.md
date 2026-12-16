# Knowledge: Refactoring Patterns

---
domain: refactor
relates-to: [code-review, writing-tests]
---

## Entry: Make the change easy, then make the easy change

```yaml
id: make-change-easy
importance: 0.95
tags: [strategy, kent-beck, sequencing]
connects-to: [tests-as-safety-net, small-steps]
```

When a feature/fix is hard because of the current structure, first refactor
(behavior-preserving) so the change becomes easy — then make the easy change.
Keep the two phases in separate commits: "refactor: …" then "feat/fix: …". Never
mix a behavior change into a refactor commit.

## Entry: Tests are the safety net — pin behavior first

```yaml
id: tests-as-safety-net
importance: 0.95
tags: [tests, safety, characterization]
connects-to: [make-change-easy, small-steps]
```

A refactor is only safe if you can prove behavior didn't change. Ensure tests
cover the code you'll touch (add characterization tests for legacy code with
none) and that they pass before and after. Run them after each step, not just at
the end. No tests + risky refactor = rewrite-by-hope.

## Entry: Small, reversible steps

```yaml
id: small-steps
importance: 0.9
tags: [method, incremental]
connects-to: [tests-as-safety-net]
```

Apply one named transformation at a time (extract function, rename, inline,
introduce parameter, move method) and keep the code green between each. Small
steps localize mistakes and keep diffs reviewable. If a step turns red and you
can't see why in a minute, revert it and take a smaller one.

## Entry: Common smells and their refactorings

```yaml
id: smells
importance: 0.8
tags: [code-smells, catalog]
connects-to: [small-steps]
```

Long function → extract functions by responsibility. Duplicated logic → extract
shared helper (but tolerate a little duplication over the wrong abstraction).
Long parameter list → introduce a params object/dataclass. Feature envy / data
clump → move behavior next to its data. Deep nesting → guard clauses / early
return. Boolean flag args → split into separate functions.

## Entry: Rename for intent

```yaml
id: rename-for-intent
importance: 0.7
tags: [naming, readability]
connects-to: [smells]
```

The cheapest high-value refactor: rename variables/functions/types to say what
they mean. Names that describe purpose (not type or mechanism) remove the need
for comments. Use the tooling/grep to rename consistently across call sites.

## Entry: Don't abstract too early (rule of three)

```yaml
id: rule-of-three
importance: 0.7
tags: [abstraction, yagni, caution]
connects-to: [smells]
```

Two similar pieces of code aren't yet a pattern; wait for the third before
extracting a shared abstraction. A premature, wrong abstraction is more costly
to undo than duplication. Prefer the change that keeps options open.
