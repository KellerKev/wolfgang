# The agent harness: tools, skills, memory, data

The harness is everything around the model that lets it do real work safely. The model can
read and change code, run commands, search the web, query data and call your tools. You decide
which of those actions run, see each change before it happens, and can take changes back.

This page covers:

- [Working with the agent](#working-with-the-agent): plan mode, self-verification, sub-agents, todos, questions
- [Approvals, diffs and undo](#approvals-diffs-and-undo)
- [Tools the model can call](#tools-the-model-can-call)
- [Skills](#skills)
- [MCP and SMCP tools](#mcp-and-smcp-tools)
- [Memory](#memory)
- [Code search](#code-search)
- [Querying lakehouses and databases (lakesh)](#querying-lakehouses--databases-lakesh)
- [Images](#images)
- [PDFs](#pdfs)
- [Long sessions](#long-sessions)
- [Keyboard and screen](#keyboard-and-screen)
- [Plugins](#plugins)

Every model backend gets the same harness: local and self-hosted models, hosted APIs (OpenAI,
Anthropic, Google Gemini, Mistral, Groq, OpenRouter, any OpenAI-compatible API) and OAA gateways.
The controls in [Guardian](guardian.md) decide what may go where. [Commands and
configuration](reference.md) lists every command and setting.

---

## Working with the agent

These controls make the agent plan before it edits, check its own work and stay within limits.
Settings marked `[harness]` live in `~/.wolfgang/config.toml`. A slash command that changes one
also saves it.

| Control | Command | What it is good for |
|---------|---------|---------------------|
| **Modes** | Shift+Tab cycles Approve → Auto → Plan · `/mode approve\|auto\|plan` · `--auto` · `[harness] start_mode` | How much the agent may do without asking. See [Modes: approve, auto and plan](#modes-approve-auto-and-plan). |
| **Plan mode** | `/plan` (`/p`) · Shift+Tab in the terminal UI | Investigate and agree a plan before any file changes. |
| **Auto plan** | `/autoplan on\|off` (`[harness] auto_plan`, on) | The model is told to enter plan mode by itself for complex or multi-file changes. |
| **Self-verification** | `/verify on\|off\|run\|set <cmd>` (`verify_enabled`, off) | After edits, runs your tests and hands failures back to the model to fix, a bounded number of times. |
| **Step cap** | `/maxsteps <N>` (`max_steps`, 25) | Stops a turn after N model steps (request and response rounds; one step can run several tools) and waits for you. |
| **Parallel tools** | `[harness] parallel_tools` (on), `max_parallel` (4) | `glob`, `grep` and `ls` calls from one step run at the same time. Everything else stays sequential. |
| **Sub-agents** | `/role run <role> <task>` · `/skill run <name> <task>` | Hand a focused task to a separate agent with a restricted tool set. |
| **Todos** | `/todos` (`todos`, on) | The model keeps a checklist for multi-step work. |
| **Clarifying questions** | `/clarify on\|off` (`clarify`, on) | On an ambiguous request the model asks multiple-choice questions instead of guessing. |
| **Bypass** | `/bypass` (`/by`) · `/safeguards` (`/sg`) | Approve everything for this session; turn approvals back on. Never saved. |
| **Undo** | `/undo` (`/u`) | Take back the agent's last file change. Repeatable. |

`/autoplan`, `/clarify` and the todo setting change the instructions in the system prompt, so they
apply from the next session.

### Plan mode

Plan mode is a read-only phase: the model can read, search and ask questions, but cannot change
anything. Use it for changes that touch several files, or whenever you want to see the approach
first.

- **Blocked in plan mode:** `bash`, `write`, `edit`, `lakesh_query`, every MCP and SMCP tool, and any
  tool a plugin marks as plan-blocked. Searches, memory notes and todos still work.
- **Entering:** `/plan` toggles it; `/mode plan` and Shift+Tab in the terminal UI get there too. The
  model can also enter it itself (`enter_plan_mode`), which auto plan encourages.
- **After the plan:** an approved plan is carried out in the mode you came from, so a plan made from
  auto mode is carried out in auto mode.
- **Leaving:** the model presents its plan (`exit_plan_mode`). The terminal UI shows the plan with
  *Execute now* and *Reject*. Tab opens a comment box (a comment on an approval goes to the model
  with it), and Esc rejects; a comment on a rejection goes back to the model as
  feedback. The plain REPL asks `Approve this plan? [y/n]`.

### Self-verification

After a turn in which the agent changed files, Wolfgang runs your verification command. If it
fails, the output goes back to the model with the instruction to fix the cause. This repeats up to
`verify_max_retries` times (2).

- `/verify on` enables it, and `/verify run` runs it now. `/verify set <cmd>` sets the command
  (`[harness] verify_command`; empty means auto-detect).
- Auto-detection, in order:
  - `pixi run test` (a pixi.toml with a `test` task)
  - `npm test` (a package.json with a `test` script)
  - `cargo test`
  - `pytest -q` (pyproject.toml, pytest.ini or a `tests/` directory)
  - `make test`
- The command is your own, so it runs without an approval prompt. Its time limit is
  `verify_timeout` (600 s). Its output is masked like any tool output when personal-data masking
  is on.

### Sub-agents and model roles

A sub-agent is a second agent with its own short history and a restricted tool set. It returns a
concise summary, so a large exploration does not fill your main conversation.

- The model delegates with the `subagent` tool. By default a sub-agent may use only `read`, `glob`,
  `grep`, `ls` and `web_search`.
- Sub-agents can nest two levels deep, and each has its own step cap (`max_steps`).
- Every tool call a sub-agent makes passes the same approval and guard checks as yours.
- **Roles** route a sub-agent to a different model: a large model for design, a local one for code,
  a cheap one for summaries. `subagent(role="architect", …)` changes only the model, never the
  tools. `/role run <role> <task>` starts one yourself. Roles and orchestrator mode are set up in
  [Getting started](getting-started.md).
- `/skill run <name> <task>` runs a skill as a sub-agent; see [Skills](#skills).

### Todos and questions

- **Todos.** With `todos` on, the model is asked to keep a checklist (`todo_write`) with exactly one
  item in progress. `/todos` shows it. Each project folder has its own list, stored in
  `~/.wolfgang/tasks.json`; it stays after `/clear`.
- **Clarifying questions.** With `clarify` on, the model asks through `ask_user_question`: one to
  four questions, each with two to four options plus *Something else*. The terminal UI shows a
  panel (Left/Right between questions, Esc cancels); the REPL shows numbered choices. If the model
  writes its questions as plain text instead, the REPL reminds it once to use the tool.
- **`/wizard`** (`/w`, terminal UI) is a fixed intake questionnaire for writing a new Python script:
  goal, inputs and outputs, libraries, how it will run. The answers start the task.

---

## Approvals, diffs and undo

You see what the agent is about to do before it happens, and decide how far your answer reaches.

**What asks first:**

- writing or editing a file, with a diff of the change
- running a shell command, showing the exact command
- reading a file in a folder you have not yet allowed
- `glob`, `grep` or `ls` in a folder outside the project that you have not yet allowed to be read
  (the same permission as `read`)
- `web_search`, every MCP and SMCP tool, and `lakesh_query`

`glob`, `grep` and `ls` inside the project folder do not ask.

**How far an answer reaches:**

| Answer | Files (`read`, `write`, `edit`) | Shell commands |
|---|---|---|
| *Allow once* | this call | this call |
| *For this session* | that folder and below, until you quit | that exact command, until you quit |
| *Always* (saved) | that folder and below | simple programs (`ls`, `cat`, …): every use of the program. Programs that run other programs (git, npm, pip, python, make, docker, sed, find, env, sudo, …): only that exact command |

- Commands containing `;`, `|`, `&`, `>`, `<`, `` ` ``, `$(`, `${` or a line break are never
  covered by a program-wide grant, only by a grant for that exact command.
- Saved answers go to `~/.wolfgang/extensions/permissions.json`. They are kept per project
  directory, so they apply when Wolfgang starts in that directory again.
- Grants on `/` or your home directory are ignored, as is a permissions file that other users can
  write.

```text
❯ create scratch.txt with the line hello

  Approve write: scratch.txt
  write scratch.txt — proposed changes:
  --- a/scratch.txt
  +++ b/scratch.txt
  @@ -0,0 +1 @@
  +hello

  Allow once
  Allow writing to this folder for this session
  Always allow writing to this folder (persists)
  Deny
```

**Never allowed, even with approval:**

- Credential files and folders, for all file tools and searches:
  - `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.azure`, `~/.kube`, `~/.docker`
  - Git and package-registry credentials, `.netrc`, `.pgpass`, password stores and browser profiles
  - `*.pem`, `*.key`, `id_rsa` and similar key files
  - `.env` files (templates such as `.env.example` are allowed)

  `WOLFGANG_ALLOW_SENSITIVE_PATHS=1` lifts this.
- Wolfgang's own control files, for `write` and `edit`:
  - `config.toml`, `extensions/`, `hooks/`, `sandboxes/`, `skills/`, `plugins/`, `system_prompt.md`
  - the secret store, guard and sandbox keys
  - pinned server keys and `receipts.jsonl`

  This stops an injected instruction from widening the agent's own permissions. Edit these files
  yourself. [SECURITY.md](../SECURITY.md) has the full list.

Shell commands run without Wolfgang's own secrets in their environment; see [Commands and
configuration](reference.md#harness).

**Bypass.** `/bypass` or the `--bypass` (or `--yolo`) flag
answers every approval prompt with *allow*, for this session only. That includes reads, web search,
MCP/SMCP tools and lakesh queries. It never answers your saved *Deny* decisions, and it does not lift:

- plan mode
- read-only mode
- your hooks
- private-session refusals
- the never-allowed paths above

`/safeguards`, `/mode approve` or Shift+Tab in the terminal UI turns approvals back on. The header shows `[BYPASS]` while it is active. A sandbox
profile can refuse bypass ([Sandboxes](SANDBOX.md)).

### Modes: approve, auto and plan

| Mode | What runs without asking | Switch |
|---|---|---|
| **Approve** (default) | Nothing that changes something or leaves the project; everything above asks | `/mode approve`, `/auto off` |
| **Auto** | What a check judges safe for what you asked; risky calls are refused or come to you | `/auto`, `/mode auto`, `--auto` |
| **Plan** | Reading, searching and questions only; then a plan for you to approve | `/plan`, `/mode plan` |

Shift+Tab (or Ctrl+P outside editor terminals) in the terminal UI cycles Approve → Auto → Plan;
[`[keys]`](reference.md#keys) can move it to another key. `[harness] start_mode` (`approve`, `auto`
or `plan`) sets the mode a session starts in. The header shows `[AUTO]` or `[PLAN MODE]`. Bypass is
not one of the modes: it is never one keypress away, and the mode key leaves it.

**What auto mode does.** It answers only the questions approve mode would ask you. Saved and
session grants, read-only mode, plan mode, hooks, the content guard and the never-allowed paths
apply as before.

1. **Rules no model decides:**
   - *Always asks you:* a write outside the project folder; a write to a file that decides what
     runs later or holds secrets; a shell command that names such a file; a lakesh query that
     reads files.
     - These files are shell startup files, git hooks and `.git/config`, `.husky/`, Wolfgang's
       own configuration and `WOLFGANG.md`.
     - Also package manager settings (`.npmrc`, `pip.conf`, …), `.env` files and `~/.ssh`.
   - *Runs without a check:* an edit inside the project, and a shell command that only reads (the
     rules of read-only mode).
2. **The check.** Everything else goes to a model with your recent messages and the tool call.
   - **Who counts.** Only your own words (prompts, queued messages, answers to the model's
     questions) count as asking for something. The model's text, file contents and tool output
     never do. The tool call itself is treated as data.
   - **What runs:**
     - Low risk (reads, tests, linters) runs.
     - Medium risk (changes inside the project, commits) runs when it serves what you asked.
     - High risk (package installs, pushes, deletions outside build output, network transfers,
       anything outside the project) runs only when you asked for that kind of action.
     - Critical risk never runs without you.
   - **When a call may not run:**
     - If you didn't ask for it, the call is refused back to the model with the reason, so it can
       find a safer way.
     - It comes to you instead, with the reason on the approval prompt, in these cases: you asked
       for it; the model repeats a refused call; 3 calls in a row (or 10 in one turn) were
       refused; or the check failed, timed out or gave no verdict.
3. **Every decision is shown.** You see a status line, `auto ✓ bash pytest -q — runs the
   project's tests` or `auto ✗ … — refused: …`.

**Which model checks.**
- By default, the model you work with. It already sees the conversation, so nobody new learns
  about your work.
- `[guardian] auto_role` names a `[roles]` entry to use instead, for example a small fast model.
- The check is masked like every other request when personal-data masking is on, and in a private
  session it goes only to private models.
- Each check is one extra short request (2–6 seconds with a hosted model) for each call that
  would otherwise ask.
- An OAA gateway's own checks see these requests too; a gateway can refuse one that quotes a
  dangerous command, and auto mode then asks you.

```toml
[harness]
start_mode   = "auto"      # approve | auto | plan

[guardian]
auto_role    = ""          # a [roles] name for the check; "" = the model you work with
auto_timeout = 30          # seconds; a slower check asks you
```

**In the plain REPL** (`wolfgang --no-tui`) the same question is asked on the terminal:
`[y] once · [s] for this session · [a] always (saved) · [n] deny`; for edits the proposed diff is
shown first. Anything but y, s or a denies. Without a terminal to ask on (input piped in),
an action that needs approval is refused unless it was granted before or bypass is on.

**Undo.** `/undo` restores the file as it was before the agent's last `write` or `edit`. A file the
agent created is deleted. Repeat it to step further back. Changes made through shell commands
cannot be undone this way. The undo history lasts until you quit.

---

## Tools the model can call

These are the built-in tools every model sees (unless a sandbox profile or a setting hides them).
The model may use other argument names; common aliases such as `file_path` or `old_string` are
accepted.

| Tool | What it does | Good for |
|------|--------------|----------|
| `read` | Shows a file with line numbers. Without `limit` it stops at 2000 lines. A PDF gives its text page by page; other binary files are named, not shown. | Looking at code or a document without flooding the context. |
| `write` | Creates or overwrites a file, making folders as needed. | New files and full rewrites, with a diff to approve. |
| `edit` | Replaces an exact string. It must be unique unless `all=true`. | Small, reviewable changes. |
| `glob` | Files matching a pattern, newest first, at most 100. | Finding files quickly. |
| `grep` | Lines matching a regular expression in a file or folder, PDFs included, at most 50 hits. A pattern that makes no progress for 5 seconds is stopped; the whole search stops after 30. Binary files are skipped. | Finding a symbol or string. |
| `ls` | A folder's entries with sizes, at most 50. | Getting your bearings. |
| `bash` | Runs a shell command (default limit 60 s). Long output keeps its start and end (30,000 characters), followed by the exit code. | Builds, tests, Git, any command-line tool. |
| `enter_plan_mode` / `exit_plan_mode` | Starts the read-only phase; presents the plan for approval. | Agreeing on an approach first. |
| `ask_user_question` | One to four multiple-choice questions. | Settling an ambiguous request. |
| `web_search` | Searches DuckDuckGo, returns five results and the text of the first two pages (marked as untrusted). It never fetches local or private-network addresses. `allowed_domains` narrows the results. | Current documentation and error messages. |
| `todo_write` | Replaces the checklist. | Tracking multi-step work. |
| `subagent` | Runs a focused sub-task in a separate, restricted agent, optionally on a role's model. | Broad exploration without filling the context. |
| `skill` | Loads a skill's instructions, or runs the skill as a sub-agent when given a task. | Reusable expertise. |
| `memory_write` | Saves a note, global or for this project. | Remembering build commands, conventions and preferences across sessions. |
| `recall` | Semantic search of memory. Scope: `all`, `global`, `project` or `skill:<name>`. | Earlier decisions and facts. |
| `forget` | Deletes a note by id or best match. | Removing wrong or outdated notes. |
| `memory_reflect` | Collects what memory holds on a topic, with tags and links. | Summarising what is known. |
| `memory_prune` | Lists stale or unimportant notes; deletes them only with `apply=true`. | Keeping memory tidy. |
| `memory_consolidate` | Merges near-duplicate notes with the model; only with `apply=true`. | Reducing clutter. |
| `code_search` | Semantic search over this project's code; see [Code search](#code-search). | Questions like "where is X handled". |
| `lakesh_profiles` / `lakesh_query` | Lists catalogs; runs read-only SQL; see [lakesh](#querying-lakehouses--databases-lakesh). | Answering data questions. |

**External tools.** The model sees tools from [MCP and SMCP](#mcp-and-smcp-tools) servers as
`mcp__<server>__<tool>` and `smcp__<server>__<tool>`. Plugins can add their own tools.

- The memory tools need the graph memory except `memory_write`, which falls back to a flat file.
- `code_search` needs the graph memory package.
- The lakesh tools appear only when lakesh is installed and enabled.

---

## Skills

A skill is packaged expertise: instructions in a `SKILL.md`, a list of the tools it may use, and,
optionally, a knowledge folder of facts. Skills let the agent follow your team's way of reviewing,
committing or querying without you repeating it.

- **Auto-loading.** Before each request, Wolfgang compares the conversation's first message and
  your latest one with each skill's `Triggers:`, name and description. It adds up to two matching
  skills to the instructions, so a skill asked for at the start stays loaded. "Review
  this diff" pulls in `code-review` without you naming it. `/skill autoload on|off`
  (`[harness] skill_autoload`, on).
- **Mandatory skills** are always included (`/skill mandatory <name>`).
- **Other skills** the model loads itself with the `skill` tool. It sees a list of them in its
  instructions. A skill can name others it `requires`, and they load with it.
- **Running a skill as a sub-agent.** `/skill run <name> <task>`, or the model's
  `skill(command=<name>, prompt=<task>)`, runs the task in a sub-agent. That sub-agent may use only
  the skill's `allowed-tools`, plus `skill` and `recall`; without `allowed-tools`, the read-only
  default set. `/skill run <name>` without a task shows the skill's instructions.
- **Knowledge.** A skill's `knowledge/` files are indexed into memory (scope `skill:<name>`) the
  first time the skill is used. The most relevant facts come along when it loads, and the model can
  `recall(scope="skill:<name>", …)` for more. `/skill knowledge <name>` re-indexes them and lists
  the entries.

```text
/skill list                          # every skill and its state (on, off, mandatory)
/skill enable|disable|mandatory <n>  # saved in ~/.wolfgang/extensions/skills.json
/skill run code-review check the last commit
/skill knowledge code-review
```

**Bundled skills** (in [`wolfgang/skills/`](../wolfgang/skills)):

- **Engineering**: `code-review` · `security-review` · `debugging` · `refactor` · `performance` ·
  `writing-tests` · `architecture-review` · `documentation` · `git-commit` · `find-skill` (picks a
  skill for a task) · `engineering-style` (mandatory house rules)
- **Data**: `lakesh` · `iceberg` · `duckdb` · `ducklake` (see [lakesh](#querying-lakehouses--databases-lakesh))

All bundled skills are original and MIT-licensed. No third-party skills are bundled.

### Write your own skill

Create a folder with a `SKILL.md`:

```markdown
---
name: release-notes
description: >-
  Write release notes from the commits since the last tag.
  Triggers: release notes, changelog entry, what changed since
allowed-tools:
  - read
  - grep
  - bash
requires: [git-commit]
---

# Release notes

1. Find the last tag with `git describe --tags --abbrev=0` …
```

Frontmatter keys:

| Key | Meaning |
|---|---|
| `name` | Skill name (default: the folder name). |
| `description` | What it does. A trailing `Triggers: a, b, c` lists the phrases that auto-load it. |
| `allowed-tools` | Tools the skill may use when it runs as a sub-agent. |
| `mandatory: true` | Always included. |
| `enabled: false` | Off until you enable it. |
| `requires` | Other skills loaded with this one. |

Then tell Wolfgang where your skills live, in `~/.wolfgang/extensions/skills.json`:

```json
{ "paths": ["~/team-skills"] }
```

A path is either one skill folder or a folder of skill folders. A skill with the same name as a
bundled one replaces it.

**Knowledge files** go in `knowledge/*.knowledge.md`. A file is one fact, or several, each written
as:

````markdown
## Entry: Tags are signed
```yaml
id: signed-tags
importance: 0.8
tags: [git, release]
```
Release tags are always created with `git tag -s`.
````

---

## MCP and SMCP tools

Connect the agent to your own tools: issue trackers, internal APIs, document search, other agents.

- **MCP** (Model Context Protocol) is the open standard most tool servers speak.
- **[SMCP](https://github.com/KellerKev/smcp)** carries authenticated, encrypted tool calls between
  agents, tools and other agents. Use it when a tool server holds sensitive data or sits outside
  your machine.

Both work with every model backend.

| | MCP | SMCP |
|---|-----|------|
| Transport | `http` (streamable HTTP) · `sse` · `stdio` | WebSocket: SMCP 4.0 (identity keys, keys per session) or v3 (Fernet + mutual payload HMAC) |
| Configuration | `~/.wolfgang/extensions/mcp.json` | `~/.wolfgang/extensions/smcp.json` (written by `/smcp add`) |
| Commands | `/mcp list\|tools [s]\|health\|resources <s>\|prompts <s>` | `/smcp list\|add\|health\|tools [s]\|rm` |
| Tool names | `mcp__<server>__<tool>` | `smcp__<server>__<tool>` |

`/mcp tools` is in the terminal UI only. There is no `/mcp add`: edit `mcp.json` yourself (the
agent cannot, by design).

```json
{
  "mcpServers": {
    "docs": {
      "type": "http",
      "url": "https://mcp.example.com/mcp",
      "headers": { "Authorization": "Bearer ${secret:DOCS_TOKEN}" }
    },
    "files": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "."]
    }
  }
}
```

- `type` is required; an entry without it is skipped.
- `${secret:NAME}` is filled in from the encrypted secret store (`wolfgang secrets set NAME`).
- A stdio server can also take `env`.
- A server can carry an `xaa` block, so that its token comes from your identity provider
  (Cross-App Access).

```text
/mcp health                     # can each server be reached?
/smcp add tools ws://localhost:8767 secret_key=… api_key=…
/smcp tools tools
```

**What protects you:**

- Each external tool asks for approval the first time (once, session, or always).
- External tools are blocked in plan mode and denied in read-only mode, unless you list them in
  `[guardian] readonly_allow_tools`.
- The [content guard](guardian.md#content-guard-tool-output-tool-definitions-and-recalled-memory)
  (on by default) checks their definitions and output. A tool whose definition changes during the
  session is dropped.

MCP resources and prompts can be listed (`/mcp resources`, `/mcp prompts`) but are not given to the
model. SMCP in depth, including gateway tool servers, is on [the gateway page](gateway.md).

---

## Memory

Memory lets the agent keep what it learns across sessions: build commands, conventions, decisions,
your preferences. You do not have to repeat them.

### What is always loaded

- `~/.wolfgang/MEMORY.md`: your standing preferences, written by you.
- `WOLFGANG.md` in the directory Wolfgang starts in (or `--project`): instructions for this project.
  `/init` asks the agent to write or improve one from your codebase.

Both go into the system prompt at the start of each session.

### Graph memory (Zettelkasten memory)

[Zettelkasten memory](https://github.com/KellerKev/zettelkasten-memory) provides private, linked
long-term memory for agents. Each note is linked to related notes, and recall is by meaning, not
only by keyword. Notes are kept on your machine in `~/.wolfgang/memory/zettel/`. A checkout
includes it. With a PyPI install, add it as shown in [Getting started](getting-started.md). Without
it, Wolfgang uses plain notes and keeps working.

- **Scopes:**
  - `global`: everywhere
  - `project`: this start directory, so a subdirectory is a different project
  - `skill:<name>`: a skill's knowledge
- **Auto-recall** (`/memory auto on`, off by default) adds the notes most relevant to each message,
  up to `recall_tokens`, marked "verify before relying on it".
- **Protection.** Recalled notes are masked when personal-data masking is on, and checked by the
  content guard.

```text
/memory                         # status and the list of subcommands
/memory add Wolfgang verifies changes with pixi run test
/memory search verify my work   # semantic results
/memory forget <id or text>
/memory reflect <topic>         # what memory knows about a topic
/memory prune [older <days>] [apply]   # stale notes; deletes only with apply
/memory consolidate [apply]     # merge near-duplicates with the model
/memory graph [html]            # export the link graph (dot or HTML)
/memory stats
/memory backend auto|zettel|flat|none
/memory show                    # the always-loaded memory
```

`/memory edit` (opens `WOLFGANG.md` in `$EDITOR`) and `/memory provider` are in the plain REPL.

**Backends:**

| `[memory] backend` | Behaviour |
|---|---|
| `auto` (default) | Graph memory when Zettelkasten memory is installed, otherwise flat. |
| `zettel` | Graph memory. |
| `flat` or `none` | No graph. Notes are appended to `~/.wolfgang/memory/MEMORY.md`, which is loaded into the system prompt (its first 200 lines). |

Notes in the flat files are copied into the graph once, when the first note is saved there.

**Embeddings** (how notes are compared by meaning):

1. `[memory] embedding_provider`, when set: `ollama`, `openai-compat` (with `embedding_base_url`,
   e.g. a llama.cpp router), the hosted `openai`, `voyage` or `cohere`, `sentence-transformers`, or
   `tfidf`.
2. Otherwise, with `--auto-discover`, the discovered embedding model.
3. Otherwise a local Ollama embedding model, preferring `nomic-embed-text`.
4. Otherwise offline TF-IDF.

**Further `[memory]` settings:**

| Key | Default | Meaning |
|---|---|---|
| `recall_tokens` | 1500 | Budget for auto-recalled notes. |
| `max_zettels` | 5000 | Most notes kept per scope. |
| `connection_threshold` | 0.25 | Similarity at which notes are linked. |
| `persist_dir` | `""` | Storage folder (default `~/.wolfgang/memory/zettel`). |
| `index_backend` | `embedding` | `embedding`, `hybrid` (TF-IDF plus embeddings) or `faiss` (large stores). |
| `faiss_index` | `hnsw` | With `faiss`: `flat` or `hnsw`. |
| `importance_half_life_days` | 0 | When set, unused notes lose importance over time. |
| `reinforcement` | 0.0 | When above 0, recalled notes gain importance. |
| `journal` | true | Append-only journal for crash recovery. |

### Shared memory over SMCP

One Zettelkasten memory server can serve several agents, for example a team's shared knowledge. It
is reached as an SMCP server:

```text
/smcp add memory ws://memory.internal:8767 secret_key=…
/smcp tools memory
```

Its tools appear as `smcp__memory__<tool>`. They ask for approval and are guarded like any external
tool. The local memory above keeps working alongside it.

---

## Code search

`code_search` finds code by meaning ("where are retries handled", "what builds the request"). The
agent reads the few places that matter instead of whole files.

- The index covers the Git repository Wolfgang runs in (or the start directory) and lives in
  `~/.wolfgang/code_index/`.
- It is built on first use and refreshed when the agent writes or edits a file. Embeddings are
  offline TF-IDF unless you set an embedding provider for memory.
- `/index` rebuilds it; `/index status` shows its size.
- `/rag on|off` (`[code_rag] enabled`) turns code search on or off.
- It needs the Zettelkasten memory package.

---

## Querying lakehouses & databases (lakesh)

Ask data questions in plain language: the agent writes the SQL and runs it against your catalogs.
It uses a read-only query tool backed by [lakesh](https://github.com/KellerKev/lakesh), a
DuckDB-powered SQL layer over Iceberg REST catalogs, DuckLake metastores and (via DuckDB) ordinary
files and databases. No MCP server needs to be set up.

Two tools are exposed to the model:

| Tool | Purpose |
|------|---------|
| `lakesh_profiles` | List configured catalog profiles (name, type, default catalog). |
| `lakesh_query` | Run **read-only** SQL against a profile → JSON `{columns, rows, row_count, truncated_at}`. |

Tables are addressed `<catalog>.<namespace>.<table>`: `ice` for Iceberg REST, or the profile's
`catalog` (default `lake`) for DuckLake. Four bundled skills ([`lakesh`](../wolfgang/skills/lakesh),
[`iceberg`](../wolfgang/skills/iceberg), [`duckdb`](../wolfgang/skills/duckdb),
[`ducklake`](../wolfgang/skills/ducklake)) teach the agent the idioms (discovery, snapshots,
pushdown), with a knowledge base.

**Catalog config** (`~/.config/lakesh/config.toml`, or set `[lakesh] config_path`):

```toml
default = "local"

[profiles.local]                       # Iceberg REST
uri       = "http://127.0.0.1:8181"
warehouse = "lake"
[profiles.local.s3]
endpoint = "http://127.0.0.1:9000"
access_key = "minioadmin"
secret_key = "minioadmin"
path_style = true

[profiles.lake_direct]                 # DuckLake
type         = "ducklake"
postgres_dsn = "dbname=ducklake host=/tmp/.pgsock port=55432 user=ducklake"
data_path    = "s3://lakehouse/data/"
catalog      = "lake"
```

**Use it.** Just ask: *"list the lakesh profiles, then show me the row count of `ice.sales.orders`
for last month."* The agent calls `lakesh_profiles`, explores with `SHOW ALL TABLES` / `DESCRIBE`,
and runs a `SELECT`.

**Safety and control.** A query leaves the machine (it reaches the catalog, its metadata database
and object storage), so `lakesh_query` is gated like an external tool:

- **Approval per profile.** The first query on a profile asks: once, for the session, or always
  (saved) for that profile.
- **Files and URLs only per query.** DuckDB can read any local file or URL
  (`read_text('~/.ssh/id_rsa')`, `read_csv('https://…')`, `FROM '/etc/passwd'`). Wolfgang parses the
  query with DuckDB's own parser. A query that uses a file or URL reader, or a path as a table, is
  never covered by a profile grant: you approve that exact query, and the approval is not saved.
- **The engine is locked down.** After the catalog is attached, local file access is switched off.
  For a DuckLake whose data is on local disk, everything except its data path and `allowed_paths` is
  switched off. DuckDB's configuration is then locked so the query cannot switch it back.
- **Read-only.** Exactly one statement, and it must read. Writes and DDL are refused unless
  `[lakesh] allow_writes = true`. `SELECT 1; COPY …` is one statement too many.
- **Plan mode** blocks the tool. **Read-only mode** denies it unless it is listed in
  `[guardian] readonly_allow_tools`, and then allows only read queries without file access.
- **A private session** refuses it unless every endpoint of the profile (catalog, Postgres host, S3
  endpoint) is on this machine or a private network. Queries that read files or URLs are refused
  there in any case.

Wolfgang `[lakesh]` config:

```toml
[lakesh]
enabled         = true      # set false to remove the tools entirely
config_path     = ""        # "" => lakesh's own discovery ($LAKESH_CONFIG, ~/.config/lakesh/config.toml)
default_profile = ""        # "" => the config's `default`
allow_writes    = false     # read-only by default
max_rows        = 1000      # per-query row cap (at most 10000)
harden_engine   = true      # switch DuckDB's local file access off after ATTACH (config locked)
allowed_paths   = []        # extra local directories for a catalog whose data is on this machine
```

> **Optional and removable.** The tool is import-guarded: `[lakesh] enabled = false`, or simply not
> having lakesh installed, hides both tools and Wolfgang runs exactly as before. Tested against
> [duckicelake](https://github.com/KellerKev/duckicelake).

---

## Images

Show the model a screenshot, a diagram or a photo of a whiteboard and ask about it. This works with
any vision-capable model:

- a hosted one from OpenAI, Anthropic, Google Gemini, Mistral and others
- a local vision model, for example behind a llama.cpp router
- an [OAA](https://github.com/KellerKev/OAA) gateway

Each backend gets the image in its own format.

Images are a terminal UI feature:

- **Attach a file.** `/image <path>`, or paste or drop a path to a `.png`, `.jpg`, `.jpeg`, `.webp`
  or `.gif` into the input.
- **Paste from the clipboard.** Ctrl+V or `/paste` (macOS; terminals do not pass image data through
  a normal paste).
- Up to 10 images ride with your **next** message. `/images` lists them; `/images clear` empties the
  list. The sent message shows `🖼×N`.
- An image larger than about 5 MB once encoded is replaced by a note saying so.

---

## PDFs

The model reads a PDF with the `read` tool, like any text file, in every interface and with every
model:

- It gets the text, page by page, with a `--- page N of M ---` line before each page. Layout,
  tables and pictures are not kept.
- Long documents are read in parts: only the pages needed for the lines asked for are extracted.
- `grep` searches PDFs too. A hit names the page and the line number `read` shows for it, so the
  model can read on from there.
- A scanned PDF has no text to read; the model is told so. Show it the pages as images instead.
- A PDF with a password says so. One encrypted with an empty password opens without asking.
- Other binary files (images, archives) are named, not dumped as unreadable bytes.

The text of a PDF comes from outside, like a web page: like every tool result, it goes through the
[content guard](guardian.md#content-guard-tool-output-tool-definitions-and-recalled-memory).

---

## Long sessions

Long sessions keep working without you trimming the history.

- **Automatic compaction.** Before each request, Wolfgang estimates the size of the conversation.
  When it would not fit the model's window, the turns between your first request and the most
  recent ones are summarised by the model (the `summarizer` role if you set one). If that is not
  enough, old tool output is cut down.
  - If a provider still rejects a request as too long, Wolfgang compacts harder and retries once.
  - The budget comes from the model's `context_window` and `max_tokens` in `[[custom_models]]`
    (`/custom add … --ctx <tokens>`), otherwise from `[harness] compaction_threshold_chars`
    (400,000).
  - `compaction_enabled = false` turns it off.
- **Output limits.** One huge result cannot crowd out everything else:
  - `bash` output keeps its first and last parts (30,000 characters in all)
  - `read` shows 2000 lines unless the model asks for a range
  - any single tool result is capped at 100,000 characters
- **Retries.** A network error, a timeout or a 429/5xx answer is retried with increasing waits,
  `[harness] retry_attempts` times (3).

---

## Keyboard and screen

### Terminal UI (`wolfgang`)

| Key | Action |
|---|---|
| Enter / Shift+Enter | Send / new line |
| Up / Down | Earlier prompts (kept in `~/.wolfgang/tui_prompt_history.jsonl`) |
| `/` | Command list with completion (Up/Down, Tab or Enter, Esc) |
| Esc | Close a dialog, or stop the current answer |
| Shift+Tab or Ctrl+P | Cycle the mode: Approve → Auto → Plan; while bypass is on, back to Approve |
| Ctrl+T | Pick a model |
| Ctrl+Y | Pick a connection (only with a provider plugin that has connections) |
| Ctrl+L | Clear the conversation; like `/clear`, this also ends a private session |
| Ctrl+V | Paste an image (macOS) |
| Ctrl+Alt+C | Copy the focused message |
| Ctrl+D | Quit |

- **Your own keys.** `[keys]` in `~/.wolfgang/config.toml` changes the keys from Shift+Tab down in
  this table, for example `mode = "f2"`; `/keys` shows the keys in effect. See
  [`[keys]`](reference.md#keys).
- **VS Code and VSCodium.** Their terminal keeps Ctrl+P (Quick Open) for itself; use Shift+Tab.
  Wolfgang warns at start when a key you set is one the editor keeps.
- Selecting text with the mouse copies it to the clipboard (OSC 52, so it also works over SSH in
  terminals that support it).
- You can type while the agent is working: your messages are queued and run in order.
- After each answer a line shows the tokens used (in→out) and the time taken.

**Header badges:**

| Badge | Meaning |
|---|---|
| `[PLAN MODE]` · `[BYPASS]` | Current mode. |
| `⚙ orchestrator[model]` | Orchestrator mode is on. |
| `🛡 RO+PII+TRIAGE` | Guardian controls that are on: read-only, personal-data masking, triage. |
| `🔒 private` | A private session: only private models are used ([Guardian](guardian.md)). |
| `⚠ a gateway sent a private turn to a frontier model` | That gateway no longer counts as private this session. |
| `🔒 PII×N` · `🏠 local` · `☁ frontier` | From the last gateway answer: values it masked; where it routed the request. |
| `🛡 sbx:… profile:… tenant:… ✓` | The gateway's view of your sandbox, profile and tenant (✓ = receipt verified). |

### Plain REPL (`wolfgang --no-tui`)

The same commands, with readline history (`~/.wolfgang/history`) and Tab completion.

- **Ctrl+C** while the agent works stops it and asks *What would you like instead?*; your answer
  continues the session.
- **Ctrl+L** clears the screen.
- Approvals need the terminal UI; see [Approvals](#approvals-diffs-and-undo).

---

## Plugins

A plugin adds capabilities without changing Wolfgang's code: a provider with its own sign-in, a tool,
a slash command, a policy check. Many of Wolfgang's own features are plugins: guardian, code
search, provider presets, hooks, the OAA gateway client.

**How a plugin is loaded.** A plugin is a Python module with a `register(host)` function. Wolfgang
loads:

1. the modules named in `~/.wolfgang/config.toml`:

   ```toml
   [plugins]
   modules = ["my_company_tools"]     # importable from Wolfgang's environment
   ```

2. every package in `wolfgang/plugins/` (the bundled ones; in a checkout you can add a folder
   there).

A plugin that fails to import or register is logged and skipped; it never stops Wolfgang starting.
Plugins run with Wolfgang's own rights, so install only code you trust.

**What `register(host)` can add:**

| Area | Host methods |
|---|---|
| Tools | `add_tool(name, description, params, fn)`. `params` maps names to `"string"`, `"integer?"` and so on (`?` = optional), and `fn(args)` returns text. Also `add_tool_owner` (hide tools while inactive) and `add_plan_blocked_tools`. |
| Commands | `add_cli_command(name, handler, help=…, aliases=…)`, where `handler(args, ctx)` reports with `ctx.status(text, kind)`; `add_help_section`; `add_cli_args` / `add_post_arg_handler` for command-line flags. |
| Hooks | `add_pre_tool_hook` (deny or change a call; it cannot approve one), `add_post_tool_hook`, `add_post_tool_result_hook`, `add_input_transform`, `add_session_start_hook`, `add_shutdown_hook`, `add_model_change_hook`. |
| Model access | `register_provider`, `add_transport_classifier`, `add_request_auth_provider`, `add_model_source`, `add_embedding_resolver`. |
| Context | `add_prompt_fragment_provider`, `add_session_context_provider`. |
| Skills and MCP | `add_skill_path` / `add_skill_dir`, `add_mcp_server`, `add_mcp_server_source`. |

For shell-command hooks that need no Python, use `[[hooks.<event>]]` in `config.toml`; see
[Sandboxes, hooks and secrets](SANDBOX.md).
