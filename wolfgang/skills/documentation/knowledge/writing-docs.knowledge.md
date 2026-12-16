# Knowledge: Writing documentation

---
domain: documentation
relates-to: [engineering-style]
---

## Entry: Audience-first

```yaml
id: audience-first
importance: 0.9
tags: [docs, audience, purpose]
connects-to: [lead-with-value]
```

Before writing, name the reader and their goal: a newcomer getting started, an integrator
needing the exact API contract, or an on-call engineer following a runbook under pressure.
Each wants different content at a different depth. Trying to serve all of them in one
undifferentiated page serves none. Pick the audience, write for them, and link to the rest.

## Entry: Lead with value, show the fast path

```yaml
id: lead-with-value
importance: 0.9
tags: [docs, readme, quickstart, structure]
connects-to: [audience-first]
```

The first screenful decides whether anyone reads on. Open with one line of what it is and
why you'd use it, then the shortest path to a working result — install + a minimal example
that runs. Push configuration, edge cases, and internals below. Inverted-pyramid: most
important first. For a README this is what/why → quick start → common tasks → config →
deeper links.

## Entry: Show, then tell — working examples

```yaml
id: working-examples
importance: 0.9
tags: [docs, examples, correctness]
connects-to: [lead-with-value]
```

A correct, copy-pasteable example teaches faster than paragraphs of description. Include
expected output when it clarifies. Critically, examples must **actually work** — verify
commands, flags, and API calls against the real code (`read`/`grep`), don't invent them. A
broken example in docs is worse than none: it destroys trust in everything else on the page.

## Entry: Docstrings explain why and the contract

```yaml
id: docstrings-why
importance: 0.8
tags: [docs, docstrings, comments, contract]
connects-to: [working-examples]
```

Code says *what*; a good docstring/comment says *why* and states the non-obvious contract:
invariants, units, valid ranges, side effects, ownership, thread-safety, and error
behavior. Skip narrating obvious lines (`# increment i`). Match the project's docstring
convention (Google/NumPy/Javadoc/…). For an API, document params (type, required/default),
return shape, and the errors a caller must handle.

## Entry: Keep docs honest and current

```yaml
id: keep-current
importance: 0.8
tags: [docs, maintenance, accuracy]
connects-to: [docstrings-why]
```

Document what the code does **today**, not aspirations — and note known limitations rather
than hiding them. Stale docs are a liability; keep documentation next to the code it
describes so it's updated in the same change, and prefer generating reference material from
the source where possible. When you change behavior, update its docs in the same commit.
