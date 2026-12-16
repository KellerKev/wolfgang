---
name: find-skill
description: >-
  Discover which skills are available and load the right one for a task. Use
  when unsure whether a skill exists for what the user wants, or to pick and
  load a relevant skill before starting.
  Triggers: which skill, how should I approach, what skill, skill for this, find a skill
allowed-tools:
  - skill
---

# Find Skill

Skills are reusable playbooks. Before doing a complex task from scratch, check
whether a skill already covers it.

## Workflow

1. Look at the "Available skills" list in your system context (each entry has a
   name + description). Match the user's request to a skill's description.
2. Load the best match with the `skill` tool: `skill(command="<name>")` to read
   its instructions, then follow them. A loaded skill may tell you to load
   further skills — do so.
3. If several apply, load the most specific one first. If none fit, proceed
   normally and tell the user no specific skill matched.

Examples: "review my changes" → `code-review`; "this test fails" → `debugging`;
"clean up this module" → `refactor`; "add tests" → `writing-tests`;
"commit this" → `git-commit`.
