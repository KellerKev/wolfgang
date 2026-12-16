# The agent harness: tools, skills, memory, data

## Agentic harness

Wolfgang is a real harness, not just a chat box. Each control is a slash command and a
persisted `[harness]` setting.

| Capability | Command | What it buys you |
|------------|---------|------------------|
| **Plan mode** | `/plan` · `/autoplan on\|off` | Read-only investigation, then an approved plan before any edit. Auto-engages on complex tasks. |
| **Self-verification** | `/verify on\|off\|run\|set <cmd>` | After edits, runs your test command and feeds failures back to the model to fix — bounded retries, no infinite loops. |
| **Step cap** | `/maxsteps <N>` | Hard limit on tool calls per turn; the agent stops cleanly and waits for you. |
| **Parallel tools** | *(`[harness] parallel_tools`)* | Independent read-only tools (read/glob/grep/ls) run concurrently; writes stay sequential. |
| **Sub-agents** | `/skill run <name>` | Delegate a scoped task to a restricted sub-agent (read-only by default). |
| **Todo tracking** | `/todos` | The agent maintains a live checklist for multi-step work. |
| **Clarifying wizard** | `/clarify on\|off` · `/wizard` | On ambiguous asks, the agent pops a multiple-choice question panel instead of guessing. |
| **Dangerous mode** | `/bypass` · `/safeguards` | Auto-approve edits/commands when you trust the task (session-only; not persisted); re-arm safeguards anytime. |
| **Undo** | `/undo` | Revert the agent's last file change (repeatable). |

**Safety UX.** By default, mutating actions (write/edit/bash) prompt for approval with
a **named action** and a **diff preview** — `Allow once` · `Allow for this session` ·
`Always allow this directory` · `Deny`. Bash commands show the exact command and offer
a per-binary always-allow. **Bypass is session-only** — it is never persisted to
auto-engage on future startups (silently removing the approval gate is unsafe), and
commands with shell metacharacters (`;`, `|`, `&&`, `` ` ``, `$(`) always re-prompt.
The structured file tools also refuse known credential paths (`~/.ssh`, `~/.aws`,
`*.pem`, …) regardless of approval — override with `WOLFGANG_ALLOW_SENSITIVE_PATHS=1`.

```text
❯ create scratch.txt with the line hello

  Approve write: ./scratch.txt
  ```diff
  +hello
  ```
  [Allow once] [Allow for this session] [Always allow ./] [Deny]
```

---

## Skills

Skills are reusable, **tool-scoped** expertise. Each is a directory with a `SKILL.md`
manifest (frontmatter + instructions), optionally a `knowledge/` folder indexed into
semantic memory.

- **Auto-loading** — skills whose `Triggers:`/description match your message are
  injected automatically (no need to name them), so "review this diff" pulls in
  `code-review` and "summarize the CSV at `<url>`" pulls in `duckdb`/`lakesh`. Toggle
  with `/skill autoload on|off` (`[harness] skill_autoload`, on by default).
- **Tiers** — *mandatory* skills are always injected; *optional* skills auto-load on a
  match or via the `skill` tool; a skill can `require` others (cross-skill loading).
- **Executable** — `/skill run <name>` runs the skill as a sub-agent limited to its
  `allowed-tools`.
- **Knowledge base** — `/skill knowledge <name>` indexes `knowledge/*.md`; when a skill
  engages, its most relevant facts are recalled automatically, and the sub-agent can
  `recall(scope="skill:<name>", …)` for more.

```text
/skill list                     # show skills + state (enabled/disabled/mandatory)
/skill run code-review          # run a skill as a restricted sub-agent
/skill knowledge code-review    # index its knowledge base
```

**Bundled skills** (shipped in [`skills/`](../wolfgang/skills) and available out of the box;
toggle any via `~/.wolfgang/extensions/skills.json`):

- **Engineering** — `code-review` · `security-review` · `debugging` · `refactor` ·
  `performance` · `writing-tests` · `architecture-review` · `documentation` ·
  `git-commit` · `engineering-style` (mandatory) · `find-skill`.
- **Data / lakehouse** — `lakesh` · `iceberg` · `duckdb` · `ducklake`
  (see [Querying lakehouses & databases](#querying-lakehouses--databases-lakesh)).

> All bundled skills are **original and MIT-licensed** — free to use, modify, and
> redistribute for any purpose (open-source or commercial). No third-party skills are
> bundled.

---

## MCP + SMCP tools

Wolfgang speaks both the standard **Model Context Protocol** and the secure
**[SMCP](https://github.com/KellerKev/smcp)** variant, managed separately and both
exposed to local/OpenAI-compatible models.

| | MCP | SMCP |
|---|-----|------|
| Transport | http · sse · stdio | WebSocket: SMCP 4.0 (identity keys, keys per session) or v3 (Fernet + mutual payload-HMAC) |
| Config | `mcp.json` (`mcpServers`) | `~/.wolfgang/extensions/smcp.json` |
| Commands | `/mcp list\|tools\|health\|resources <s>\|prompts <s>` | `/smcp list\|add\|health\|tools\|rm` |
| Tool names | server-native | `smcp__<server>__<tool>` |

```text
/mcp health                     # reachability of configured MCP servers
/mcp tools glean                # list a server's tools
/smcp add malgra ws://localhost:8767 secret_key=… api_key=…
```

---

## Querying lakehouses & databases (lakesh)

Wolfgang ships a **native, read-only query tool** backed by
[lakesh](https://github.com/KellerKev/lakesh) — a DuckDB-powered SQL layer over
**Iceberg REST catalogs**, **DuckLake metastores**, and (via DuckDB) ordinary files
and databases. The agent can explore catalogs and answer data questions directly,
without you wiring up an MCP server.

Two tools are exposed to the model:

| Tool | Purpose |
|------|---------|
| `lakesh_profiles` | List configured catalog profiles (name, type, default catalog). |
| `lakesh_query` | Run **read-only** SQL against a profile → JSON `{columns, rows, row_count, truncated_at}`. |

Tables are addressed `<catalog>.<namespace>.<table>` — `ice` for Iceberg REST, the
profile's `catalog` (default `lake`) for DuckLake. Four bundled skills —
[`lakesh`](../wolfgang/skills/lakesh) · [`iceberg`](../wolfgang/skills/iceberg) · [`duckdb`](../wolfgang/skills/duckdb) ·
[`ducklake`](../wolfgang/skills/ducklake) — teach the agent the idioms (discovery, snapshots,
pushdown) with a semantic knowledge base.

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

**Use it** — just ask: *"list the lakesh profiles, then show me the row count of
`ice.sales.orders` for last month."* The agent calls `lakesh_profiles`, explores with
`SHOW ALL TABLES` / `DESCRIBE`, and runs a `SELECT`.

**Safety & control.** A query leaves the machine (it reaches the catalog, its metadata
database and object storage), so `lakesh_query` is gated like an external tool:

- **Approval per profile.** The first query on a profile asks: once, for the session, or
  always (persisted) for that profile.
- **Files and URLs only per query.** DuckDB can read any local file or URL
  (`read_text('~/.ssh/id_rsa')`, `read_csv('https://…')`, `FROM '/etc/passwd'`). Wolfgang reads
  the query with DuckDB's own parser; a query that uses a file or URL reader, or a path as a
  table, is never covered by a profile grant: you approve that exact query, and it is not
  persisted.
- **The engine is locked down.** After the catalog is attached, local file access is switched
  off (for a DuckLake whose data is on local disk: everything except its data path and
  `allowed_paths`), and DuckDB's configuration is locked so the query cannot switch it back.
- **Read-only.** Exactly one statement, and it must read; writes and DDL are refused unless
  `[lakesh] allow_writes = true`. `SELECT 1; COPY …` is one statement too many.
- **Plan mode** blocks the tool. **Read-only mode** denies it unless it is listed in
  `[guardian] readonly_allow_tools`, and then allows only read queries without file access.
- **A private session** refuses it unless every endpoint of the profile (catalog, Postgres
  host, S3 endpoint) is on this machine or a private network; queries that read files or URLs
  are refused there in any case.

Wolfgang `[lakesh]` config:

```toml
[lakesh]
enabled         = true      # set false to remove the tools entirely
config_path     = ""        # "" => lakesh's own discovery (~/.config/lakesh/config.toml)
default_profile = ""        # "" => the config's `default`
allow_writes    = false     # read-only by default
max_rows        = 1000      # per-query row cap
harden_engine   = true      # switch DuckDB's local file access off after ATTACH (config locked)
allowed_paths   = []        # extra local directories for a catalog whose data is on this machine
```

> **Optional & removable.** The tool is import-guarded: `[lakesh] enabled = false` —
> or simply not having lakesh installed — hides both tools and Wolfgang runs exactly as
> before. Tested against [duckicelake](https://github.com/KellerKev/duckicelake).

---

## Multimodal images

Attach images and ask a **vision-capable** model about them — works across every inference
path (local/OpenAI-compatible and [OAA](https://github.com/KellerKev/OAA) gateways; each gets the right wire format automatically).

- **Paste from the clipboard** — `Ctrl+V` or `/paste` grabs the current clipboard image
  (macOS, via `osascript` — terminals don't deliver image bytes through normal paste).
- **Attach a file** — `/image <path>` (or just drop/paste a path to a `.png`/`.jpg`/`.jpeg`/
  `.webp`/`.gif`). Queue **up to 10**; `/images` lists, `/images clear` empties.
- The images ride with your **next** message (the header shows `🖼×N`). The model must be
  multimodal — e.g. a vision LLM behind your llama.cpp router.

---

## Graph memory (Zettelkasten)

An optional knowledge-graph memory layer — backed by
[zettelkasten-memory](https://github.com/KellerKev/zettelkasten-memory) — with
auto-linking and semantic recall, used for **global**, **project**, and **skill**
knowledge. Installed by default; the agent runs fine without it.

```text
/memory backend                 # active backend (e.g. zettel:ollama)
/memory add Wolfgang verifies changes with pixi run test
/memory search verify my work   # semantic results, not just keyword match
/memory auto on                 # auto-inject "Relevant memory" each turn
/memory stats                   # namespaces + note counts
/memory backend none            # disable (falls back to flat MEMORY.md)
```

- **Backends:** `auto` (zettel if available → flat → off), `zettel`, `flat`, `none`.
- **Embeddings:** offline TF-IDF by default; auto-detects local Ollama
  (`nomic-embed-text`), or configure OpenAI/Voyage/Cohere/etc.
- **Project memory:** a `WOLFGANG.md` in the repo root is loaded each session.
  `/init` generates one from your codebase.
- **Tools the model can call:** `recall`, `memory_write`, `forget`.
- **Degrades gracefully:** if the backend is unavailable, memory ops become no-ops and
  the agent keeps working.
