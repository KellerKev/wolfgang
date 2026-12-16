# Knowledge: Common Bug Patterns

---
domain: code-review
relates-to: [debugging]
---

## Entry: Off-by-one in range/slice bounds

```yaml
id: off-by-one
importance: 0.9
tags: [correctness, loops, bounds, indexing]
connects-to: [missing-await]
```

Loops and slices that use `<=` vs `<`, or `len` vs `len-1`, frequently include or
exclude one element wrongly. Check: the first and last iteration, empty input,
and single-element input. In Python, `range(n)` is `0..n-1`; `a[i:j]` excludes
`j`. A reversed or `step`-ed slice (`a[::-1]`, `a[i:j:k]`) is a common place for
silent off-by-one.

## Entry: Mutable default argument

```yaml
id: mutable-default-arg
importance: 0.85
tags: [python, correctness, aliasing, gotcha]
connects-to: [off-by-one]
```

`def f(x, acc=[])` / `def f(x, opts={})` — the default is created **once** and
shared across calls, so state leaks between invocations. Use `None` and create
the container inside the function. Same class of bug: dataclass fields with
mutable defaults (use `field(default_factory=...)`).

## Entry: Unawaited coroutine / missing await

```yaml
id: missing-await
importance: 0.85
tags: [async, correctness, concurrency]
connects-to: [resource-leak]
```

Calling an `async def` without `await` returns a coroutine that never runs (and
often a "coroutine was never awaited" warning, or a silent no-op). Check every
async call site, `gather`/`create_task` usage, and that blocking calls aren't run
directly inside the event loop.

## Entry: Resource not released on error path

```yaml
id: resource-leak
importance: 0.8
tags: [correctness, resources, exceptions, cleanup]
connects-to: [broad-except]
```

Files, sockets, locks, DB connections opened without a `with`/`try-finally` leak
when an exception fires between acquire and release. Verify every acquired
resource is released on **all** paths, including early returns and raises.

## Entry: Catching/with too-broad except

```yaml
id: broad-except
importance: 0.7
tags: [error-handling, correctness, debugging]
connects-to: [resource-leak]
```

`except Exception:` (or bare `except:`) that swallows and continues hides real
failures and makes bugs invisible. Catch the narrowest type, and never silence an
exception without logging or re-raising. Bare `except:` also catches
`KeyboardInterrupt`/`SystemExit`.
