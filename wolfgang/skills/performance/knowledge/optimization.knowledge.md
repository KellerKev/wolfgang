# Knowledge: Performance optimization

---
domain: performance
relates-to: [debugging, architecture-review]
---

## Entry: Measure first — profile, don't guess

```yaml
id: measure-first
importance: 0.95
tags: [performance, profiling, benchmark, measurement]
connects-to: [amdahl]
```

Always profile the real workload before changing anything. Developers' guesses about hot
spots are wrong more often than not, and "optimizations" without a baseline often make
things slower or just add complexity. Use a profiler (cProfile/py-spy, perf, a flame
graph), `time`, or `EXPLAIN ANALYZE` for SQL. Capture a before number, change one thing,
capture an after number. No measurement, no optimization.

## Entry: Optimize the dominant cost (Amdahl's law)

```yaml
id: amdahl
importance: 0.85
tags: [performance, amdahl, prioritization]
connects-to: [measure-first]
```

Total speedup is bounded by the fraction you improve. A 100× win on code that's 2% of
runtime yields ~2%; a 2× win on the 70% hot path yields ~1.4×. Rank costs by share of
total time and attack the top of the list. Stop when you've hit "fast enough" — further
gains on cold code are wasted effort and added risk.

## Entry: Complexity beats micro-optimization

```yaml
id: complexity
importance: 0.9
tags: [performance, big-o, data-structures, algorithm]
connects-to: [n-plus-one]
```

The biggest wins are usually algorithmic: an accidental O(n²) (nested loop, repeated
`list.index`/`in` on a list, building a string with `+=` in a loop) dwarfs any constant-
factor tuning. Pick the right structure: `set`/`dict` for membership and lookup
(O(1) vs O(n)), a sorted index for ranges, a heap for top-k. Fixing the complexity class
is the fix; tuning constants on an O(n²) is rearranging deck chairs.

## Entry: N+1 and chatty I/O

```yaml
id: n-plus-one
importance: 0.9
tags: [performance, n+1, database, io, batching]
connects-to: [complexity]
```

A query or remote call **inside a loop** is the classic killer: 1 list query + N
per-row queries. Each round-trip costs latency that dwarfs CPU. Fix by batching (one
`WHERE id IN (...)`), joining, prefetching/eager-loading, or denormalizing. Cut the
*number* of round-trips, not just their individual speed. Same pattern for HTTP/RPC in a
loop — batch or parallelize independent calls.

## Entry: Caching, allocation, and doing less

```yaml
id: caching-allocation
importance: 0.8
tags: [performance, cache, memory, gc, laziness]
connects-to: [n-plus-one]
```

Memoize/cache repeated identical work — but mind invalidation and memory, and don't cache
to hide an O(n²). Reduce allocations in hot paths: stream with generators instead of
building giant intermediate lists, reuse buffers, avoid copying large structures. And the
cheapest work is skipped work: short-circuit, paginate, lazily evaluate, and push
filtering/aggregation down to the database or storage layer instead of pulling everything
into memory.
