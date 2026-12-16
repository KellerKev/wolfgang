# Knowledge: Software design principles

---
domain: architecture-review
relates-to: [refactor, performance]
---

## Entry: Coupling and cohesion

```yaml
id: coupling-cohesion
importance: 0.9
tags: [architecture, coupling, cohesion, modularity]
connects-to: [dependency-direction]
```

High **cohesion** within a module (its parts belong together, one clear responsibility)
and low **coupling** between modules (they interact through narrow, stable interfaces) is
the core of maintainable structure. Smells: a "god" module/file that does everything;
shotgun surgery (one logical change forces edits across many files — hidden coupling);
feature envy (a module constantly reaching into another's data). Aim for modules you can
understand, change, and test in isolation.

## Entry: Dependency direction & stable abstractions

```yaml
id: dependency-direction
importance: 0.9
tags: [architecture, dependencies, layering, cycles]
connects-to: [coupling-cohesion]
```

Dependencies should point toward stable, abstract things; volatile details (UI, DB,
frameworks, external APIs) should depend on the core, not the reverse. Business logic that
imports a web framework or a specific DB driver is hard to test and to change. Invert with
an interface at the boundary. **Cycles** between modules are a red flag — they mean the
two are really one tangled unit; break them with a shared abstraction or by moving code.

## Entry: Design for testability (seams)

```yaml
id: testability
importance: 0.85
tags: [architecture, testing, seams, dependency-injection]
connects-to: [dependency-direction]
```

If a class can only be tested by standing up a database, network, and clock, the seams are
in the wrong place. Push side-effecting dependencies to the edges and inject them, so the
core logic is a pure-ish function you can test with plain values. "Hard to test" is
usually the codebase telling you the design is too coupled — testability and good
boundaries are the same property viewed two ways.

## Entry: Where state lives

```yaml
id: state-ownership
importance: 0.8
tags: [architecture, state, data-flow, mutability]
connects-to: [coupling-cohesion]
```

Make state ownership explicit: one clear owner per piece of state, with changes flowing
through known paths. Hidden global or shared mutable state is the source of spooky
action-at-a-distance bugs and kills testability/concurrency. Prefer immutable data and
explicit data flow; when caching or duplicating state, name who's authoritative and how
the copies stay consistent.

## Entry: Scaling and failure assumptions

```yaml
id: scaling-failure
importance: 0.8
tags: [architecture, scalability, resilience, failure-modes]
connects-to: [state-ownership]
```

Every design encodes assumptions — expected load, data size, concurrency, latency. Make
them explicit and check them against reality. Ask what happens when a dependency is slow,
down, or returns garbage: timeouts, retries (with backoff + idempotency), graceful
degradation, and no single point of failure. Don't over-engineer for scale you don't have,
but know where the design will bend first so the next step is obvious.
