---
name: performance
description: >-
  Diagnose and fix slow or resource-hungry code — measure first, find the real
  bottleneck, then optimize. Use when the user says something is slow, wants to
  optimize, reduce latency/memory, or profile a hot path.
  Triggers: slow, performance, optimize, profile, benchmark, latency, throughput, memory, bottleneck, N+1, too slow, speed up
allowed-tools:
  - read
  - grep
  - glob
  - bash
  - recall
---

# Performance

Make code faster or lighter **without guessing**. The cardinal rule: measure before and
after — intuition about hot spots is usually wrong.

## Workflow

1. **Define the goal.** What's slow, by how much, and what's "fast enough"? (p95 latency,
   throughput, memory ceiling, a specific operation.) Get a reproducible workload.
2. **Measure.** Profile or time the real workload (`time`, a profiler, `EXPLAIN ANALYZE`
   for SQL, a benchmark harness). Find where the time/allocations actually go — the hot
   path, not the code that "looks" expensive.
3. **Find the dominant cost.** Optimize the biggest contributor first (Amdahl's law):
   a 10× win on 5% of runtime is nothing; a 2× win on 80% is huge.
4. **Fix the cause** (see classes below), changing one thing at a time.
5. **Re-measure** to confirm a real improvement, and check you didn't change behavior
   (run the tests). Keep the change only if the gain justifies any added complexity.
   `recall(scope="skill:performance", query=...)` for prior facts.

## Common wins (roughly highest-leverage first)

- **Algorithmic complexity** — an O(n²) loop or repeated linear scan beats any
  micro-optimization. Use the right data structure (set/dict for membership, index for
  lookup). This is usually the real fix.
- **N+1 / chatty I/O** — a query (or HTTP/RPC call) inside a loop. Batch it, join it,
  or prefetch. Network/DB round-trips dominate; cut their *count*.
- **Caching / memoization** — recomputing or re-fetching the same result. Cache it
  (mind invalidation and memory). Don't cache to paper over an O(n²).
- **Allocations / GC pressure** — building huge intermediate lists/strings; stream or
  use generators; reuse buffers. In hot loops, avoid per-iteration allocation.
- **Concurrency / async** — overlap independent I/O (don't serialize what can run in
  parallel); don't block the event loop with CPU work. Parallelism helps I/O-bound, not
  inherently O(n²) code.
- **Do less** — the fastest work is work you skip: lazy evaluation, short-circuiting,
  pagination, pushing filters/aggregation into the database.

## Rules

- **No optimization without a measurement** that shows the cost and confirms the win.
- Don't sacrifice correctness or readability for a gain that doesn't matter — most code
  is not hot. Optimize the proven bottleneck, leave the rest clear.
