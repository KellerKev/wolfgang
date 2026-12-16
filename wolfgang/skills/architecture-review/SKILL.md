---
name: architecture-review
description: >-
  Assess the high-level design of a codebase or proposed change — module
  boundaries, coupling, dependency direction, testability, and scaling/failure
  assumptions. Use when planning a feature or refactor, onboarding to an unfamiliar
  codebase, or reviewing a design rather than line-level code.
  Triggers: architecture, design review, module boundaries, coupling, dependencies, how is this structured, system design, scalability, refactor the design
allowed-tools:
  - read
  - glob
  - grep
  - recall
---

# Architecture Review

Evaluate structure and design — the level above `code-review` (which is line-level).
The goal: is the system organized so it can be understood, changed, tested, and scaled
without fighting it?

## Workflow

1. **Map it.** Identify the major modules/components and how they depend on each other
   (`glob`/`grep` imports, entry points, package layout). Sketch the dependency graph and
   the main data/control flow.
2. **Find the seams and the boundaries.** Where are the responsibilities? Where does one
   module reach into another's internals? Where would a change ripple widely?
3. **Assess against the dimensions below**, grounded in the actual code — not ideals.
4. **Report** the design's strengths, the real risks (with the files that embody them),
   and concrete, incremental improvements — prefer small safe moves over a rewrite. Note
   trade-offs; there's rarely one right answer. `recall(scope="skill:architecture-review", query=...)`.

## Dimensions

- **Boundaries & responsibility** — does each module have a single clear purpose, or are
  responsibilities smeared across many? Is there a god-object/file doing everything?
- **Coupling & cohesion** — low coupling between modules, high cohesion within. Flag
  modules that must change together (hidden coupling) and ones that know too much about
  each other's internals.
- **Dependency direction** — do dependencies point inward toward stable abstractions, or
  do high-level policies depend on low-level details? Watch for cycles and for business
  logic bound to a framework/DB it shouldn't know about.
- **Testability** — can the important logic be tested without spinning up the world? If
  testing forces heavy mocking or a live DB/network, the seams are in the wrong place.
- **State & data flow** — where does state live, who owns it, and is it easy to follow?
  Hidden global/shared mutable state is a smell.
- **Scaling & failure** — what are the assumptions (load, data size, concurrency)? What
  happens when a dependency is slow or down? Single points of failure?
- **Consistency** — one way to do common things (config, errors, logging, persistence),
  or many competing patterns?

## Rules

- Be concrete and incremental: tie each risk to code and propose a safe next step, not a
  ground-up rewrite. Respect existing constraints (deadlines, team size, legacy).
- Distinguish "actually risky" from "not how I'd do it." Design has trade-offs; justify
  recommendations by the cost they avoid.
