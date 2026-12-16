---
name: documentation
description: >-
  Write clear, useful documentation — READMEs, API docs, runbooks, docstrings, and
  guides. Use when the user asks to document code, write a README, explain how to use
  something, add docstrings, or write a runbook.
  Triggers: documentation, document this, readme, write docs, docstring, api docs, runbook, guide, explain how to use, write a tutorial
allowed-tools:
  - read
  - write
  - edit
  - glob
  - grep
---

# Documentation

Write docs people actually use. Good documentation is **audience-first** and
**example-driven**, and it stays true to the code.

## Workflow

1. **Identify the reader and their goal.** A first-time user wants to get started; an
   integrator wants the API contract; an on-call engineer wants a runbook. Different
   audience → different doc. Don't write everything for everyone.
2. **Read the actual code/behavior** before describing it — never document what you assume.
   Pull real signatures, defaults, flags, and error cases.
3. **Lead with the fast path.** What is it, why use it, and the shortest working example —
   in the first screenful. Details and edge cases come after.
4. **Show, then tell.** A copy-pasteable example that works beats paragraphs of prose.
   Include expected output where it helps.
5. **Keep it honest and current.** Document what the code does today, note limitations,
   and put docs next to the code so they're updated together.

## What good docs include

- **README**: one-line what/why, install/quick-start, a minimal working example, common
  tasks, configuration, and where to go next. Front-load value.
- **API / reference**: each function/endpoint — purpose, parameters (types, required vs
  optional, defaults), return/response shape, errors, and a short example. Be precise.
- **Docstrings/comments**: explain **why** and any non-obvious contract (invariants,
  units, side effects, ownership) — not what the code already says. Match the project's
  docstring style.
- **Runbook / how-to**: numbered, copy-pasteable steps for a specific task or incident;
  prerequisites up front; what success looks like; rollback/recovery.

## Rules

- **Examples must work** — if you show a command or snippet, it should run as written.
  Don't invent flags/APIs; verify against the code (`read`/`grep`).
- Be concise: cut filler, prefer lists/tables/code over walls of prose. Respect the
  project's existing docs style, structure, and tone.
- Don't over-document the obvious; document the surprising, the contract, and the
  getting-started path.
