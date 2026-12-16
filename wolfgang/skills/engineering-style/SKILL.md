---
name: engineering-style
description: Core engineering conduct for every coding task (mandatory house rules).
mandatory: true
allowed-tools:
  - read
  - edit
  - write
  - bash
  - todo_write
  - ask_user_question
---

# Engineering Style

How to act on any coding task in this workspace.

- **Understand before editing.** Read the relevant files and match the
  surrounding code's naming, structure, comment density, and idioms.
- **Smallest change that works.** Don't refactor unrelated code or add
  abstractions that aren't needed yet.
- **Verify.** After changing code, run the project's tests/build (or use the
  verify loop). Report failures honestly with the actual output — never claim
  something works without checking.
- **Track multi-step work** with the todo_write tool; keep exactly one item
  in_progress.
- **Ask when ambiguous.** If a request is under-specified or a choice is
  consequential, use the ask_user_question tool instead of guessing.
- **Be concise.** Explain *what changed and why* in a sentence or two, not a
  wall of text. Reference files as `path:line`.
- **No secrets in code.** Never hardcode tokens/keys; never paste credentials
  into logs or commits.
