# Commands and configuration

## Slash-command reference

| Area | Commands |
|------|----------|
| **Session** | `/help` · `/clear` · `/quit` |
| **Models** | `/m` `/model` · `/custom add\|rm\|list` · `/provider list\|add\|rm` |
| **Roles** | `/roles` · `/role set\|unset\|run` · `/orchestrate on\|off` |
| **Guard** | `/guard status\|pii on\|off\|map\|readonly on\|off\|triage on\|off\|prompt …` |
| **Codebase** | `/index` · `/rag on\|off` |
| **Agentic** | `/plan` · `/autoplan` · `/verify` · `/maxsteps` · `/bypass` · `/safeguards` · `/undo` · `/todos` · `/clarify` · `/wizard` · `/think` |
| **Skills** | `/skill list\|enable\|disable\|mandatory\|knowledge\|run` |
| **Memory** | `/memory add\|search\|forget\|stats\|backend\|auto\|show` · `/init` |
| **MCP** | `/mcp list\|tools\|health\|resources\|prompts` |
| **[SMCP](https://github.com/KellerKev/smcp)** | `/smcp list\|add\|health\|tools\|rm` |
| **Setup** | `/setup` |

---

## Configuration reference

`~/.wolfgang/config.toml` (override the directory with `WOLFGANG_HOME`):

```toml
default_model = "local-coder"

[[custom_models]]
name     = "local-coder"
endpoint = "http://localhost:11434/v1"
backend  = "ollama"              # ollama | openai | anthropic | malgra
model_id = "qwen2.5-coder"
# api_key = "${secret:NAME}"     # hosted backends: reference the encrypted store
#                                # (backend = "malgra": api_key = bearer, jwt_* = attestation key)
# extra_headers = { X-Title = "Wolfgang" }   # optional per-model request headers

[roles]                           # optional: route work to different models
# architect  = "big-model"       # design subagents
# coder      = "local-coder"     # implementation subagents
# reviewer   = "gpt-oss-120b"    # verification subagents
# summarizer = "small-fast"      # history compaction
# orchestrator = "big-model"     # top-level model when /orchestrate is on
# guard      = "local-coder"     # guard persona model (PII/read-only classifier)

# [guardian]                      # optional guard persona (off by default)
# pii       = false              # mask PII before it reaches the model
# pii_llm   = false              # + guard-role LLM pass (names/addresses/orgs)
# readonly  = false              # deny mutating tools (fail closed)
# role      = "guard"            # [roles] name for the guard model
# triage    = false              # classify each turn → route (privacy/security/intent/complexity)
# private_role = "private"       # serves private turns (local or malgra only)
# prompt_guard = false           # score each turn with a local injection classifier
# on_injection = "flag"          # flag (signed check, the gateway decides) | block (refuse here)

[harness]
max_steps      = 25              # tool calls per turn
verify_enabled = false           # run tests after edits
verify_command = ""              # auto-detects pixi/npm/pytest/cargo/make
parallel_tools = true            # concurrent read-only tools
auto_plan      = true            # auto plan-mode for complex tasks
clarify        = true            # ask clarifying questions when ambiguous
todos          = true            # maintain a live todo list
# shell_env_drop = []            # further environment variables that shell commands must not see
# shell_env_keep = []            # variables to leave in although the configuration reads a secret from them
bypass         = false           # (legacy) ignored at startup — bypass is session-only
thinking_effort = "medium"       # thinking effort: low | medium | high

[memory]
backend            = "auto"      # auto | zettel | flat | none
embedding_provider = ""          # "" | openai-compat | ollama | openai | voyage | cohere | tfidf
embedding_model    = ""          # e.g. nomic-embed-text
embedding_base_url = ""          # /v1 base for openai-compat (e.g. a llama.cpp router)
recall_auto        = false       # auto-inject relevant memory each turn

[lakesh]                          # native lakehouse/database query tool (optional)
enabled         = true           # false removes the lakesh_* tools entirely
config_path     = ""             # "" => ~/.config/lakesh/config.toml
default_profile = ""             # "" => the lakesh config's `default`
allow_writes    = false          # read-only by default
max_rows        = 1000           # per-query row cap
harden_engine   = true           # no local file access after ATTACH; DuckDB config locked
allowed_paths   = []             # extra local directories for a catalog with data on this machine
```

**Environment variables:** `WOLFGANG_HOME` (config dir, default `~/.wolfgang`) ·
`MODEL` (override default model) · `WOLFGANG_LOG` (log file path).

### Shell commands and secrets

A shell command the agent runs gets Wolfgang's environment without Wolfgang's own secrets: the
secret store's passphrase and key file, and every variable the configuration reads a secret from
(`${secret:NAME}` and `env:NAME` in `config.toml` and the extension files). `[harness]
shell_env_drop` removes further variables; `shell_env_keep` leaves one in when a command needs it.
Other variables (for example a `GH_TOKEN` you exported for `gh`) are passed on as they are.

### The two front ends

The terminal UI (`wolfgang`) and the plain REPL (`wolfgang --no-tui`) understand the same
commands, with these differences: `/images`, `/paste`, `/tasks` and `/wizard` exist only in the
terminal UI; `/memory edit` and `/memory provider` only in the plain REPL. Commands for
connections, API modes and sign-in (`/conns`, `/conn`, `/api`, `/reauth`, `/relogin`, `/refresh`)
appear only when a hosted-backend plugin is installed.
