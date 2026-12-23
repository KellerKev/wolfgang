# Reference

Everything Wolfgang accepts, in one place: the command line, the slash commands, keyboard
shortcuts, `~/.wolfgang/config.toml`, environment variables and the files Wolfgang keeps. For what
each feature is good for and how to use it, follow the links to the guides.

- [Command line](#command-line)
- [Slash commands](#slash-commands)
- [Keyboard shortcuts](#keyboard-shortcuts)
- [Configuration (`config.toml`)](#configuration-configtoml)
- [Environment variables](#environment-variables)
- [Files in `~/.wolfgang`](#files-in-wolfgang)
- [Tools the model can call](#tools-the-model-can-call)

---

## Command line

`wolfgang --help` (also `-h` or `wolfgang help`) prints this summary. An unknown option stops
with an error.

### Starting Wolfgang

```text
wolfgang [options]
```

| Option | Meaning |
|---|---|
| *(none)* | Start the terminal UI in the current directory |
| `--no-tui` | Start the plain REPL instead (line-based; also used when the terminal UI cannot load) |
| `-C DIR`, `--project DIR` | Work in `DIR` instead of the current directory |
| `-m NAME`, `--model NAME` | Use this model for this run without changing `default_model`; also makes `[roles]` inert for the run |
| `--bypass`, `--yolo` | Start with approvals switched off for this session (like `/bypass`). Refused in a sandbox whose profile sets `force_bypass_off` |
| `--auto` | Start in auto mode: a check approves safe tool calls, refuses risky ones the model chose on its own, and asks you about the rest (like `/auto`) |
| `--auto-discover [URL]` | List the models of an OpenAI-compatible server and use them this run; without a URL, the saved endpoints ([getting started](getting-started.md)) |
| `--version` (also `wolfgang version`) | Print the installed version |

### Subcommands

**`wolfgang provider`**: add models from a preset ([getting started](getting-started.md)).

| Command | Meaning |
|---|---|
| `wolfgang provider list [--offline] [--json]` | The presets, grouped; `--offline` skips probing local ports, `--json` prints the catalogue as JSON |
| `wolfgang provider add <preset> [model] [URL] [--name N] [--recommended] [--key-stdin]` | Add a hosted provider or local runtime; a model id chooses the model, a URL replaces the default endpoint, `--name` names the entry, `--recommended` adds every recommended model the provider offers (the newest listed one when it offers none of them), `--key-stdin` reads the API key from standard input. Exits with 1 when nothing was added |
| `wolfgang provider show <preset>` | One preset as `key=value` lines: name, kind, endpoint, key variable, key URL, recommended models |
| `wolfgang provider add oaa-gateway <URL> [model] [--keys-url URL] [--agent-id ID --agent-key FILE] [--jwt-alg ALG] [--key-stdin]` | Add an OAA gateway with its instance key pinned ([gateway.md](gateway.md)) |
| `wolfgang provider rm <preset>` (also `remove`) | Remove the preset's models; the API key stays in the store |

Presets: `openai`, `anthropic`, `gemini`, `groq`, `openrouter`, `huggingface` (Hosted);
`mistral`, `scaleway`, `nebius` (EU-hosted); `ollama`, `lmstudio`, `vllm`, `llamacpp`, `mlx`
(Local runtimes); `oaa-gateway` (OAA gateways). API keys never come from the command line: from
the environment, the secret store, a prompt, or `--key-stdin`.

**`wolfgang secrets`**: the encrypted secret store ([SANDBOX.md](SANDBOX.md), "Secrets").

| Command | Meaning |
|---|---|
| `wolfgang secrets set NAME` | Store a secret; the value is read from standard input or asked for |
| `wolfgang secrets get NAME` | Print a secret's value |
| `wolfgang secrets list` | List the stored names |
| `wolfgang secrets rm NAME` | Remove a secret |
| `wolfgang secrets import` | Move plain-text keys out of `config.toml` into the store (a backup is kept as `config.toml.bak`) |

**`wolfgang sandbox`** (preview): run Wolfgang in a podman container ([SANDBOX.md](SANDBOX.md)).

| Command | Meaning |
|---|---|
| `wolfgang sandbox run [profile] [--project DIR] [--image IMG] [--agent ID] [--no-interactive] [-- wolfgang args]` | Start a sandboxed session with a profile (default `default`); arguments after `--` go to Wolfgang inside, e.g. `-- --no-tui` |
| `wolfgang sandbox build [--image IMG]` | Build the container image (default `localhost/wolfgang:<version>`) |
| `wolfgang sandbox list` | List the profiles |
| `wolfgang sandbox show <profile>` | Print a profile, validated, with its hash |
| `wolfgang sandbox init` | Make a profile with a short wizard |
| `wolfgang sandbox keygen` | Print the launcher's public key and how to register it with an OAA gateway |

**`wolfgang guard`**: the guard service, your own AI check for a gateway ([guard.md](guard.md)).

| Command | Meaning |
|---|---|
| `wolfgang guard init [--dir ~/.wolfgang/guard] [--guard-id my-guard]` | Make a key pair and an example `guard.toml` |
| `wolfgang guard serve [--config ~/.wolfgang/guard/guard.toml]` | Run the guard service |
| `wolfgang guard pubkey [--config ~/.wolfgang/guard/guard.toml]` | Print the public key and its fingerprint |

**`wolfgang update`**: install the newest release after verifying it ([updates](updates.md)).

| Command | Meaning |
|---|---|
| `wolfgang update` | Show what is new, ask, install |
| `wolfgang update --check` | Only show whether there is a newer release |
| `wolfgang update -y` / `--yes` | Install without asking |
| `wolfgang update --pre` | Include pre-releases |

---

## Slash commands

Type these inside Wolfgang. Both front ends understand them unless the **Where** column says
otherwise (**TUI** = terminal UI, **REPL** = `wolfgang --no-tui`). In the REPL a line starting
with `/` that is not a command is sent to the model as an ordinary message; the terminal UI
answers "Unknown command".

### Session

| Command | Aliases | Meaning | Where |
|---|---|---|---|
| `/help` | `/h` | List commands and tools | both |
| `/clear` | `/c` | Start a fresh conversation (also ends a private session) | both |
| `/quit` | `/q`, `exit` | Quit | both |
| `/setup` | | Look for a running Ollama and pick one of its models; otherwise explains how to add a model | both |
| `/init` | | Ask the agent to write `WOLFGANG.md`, the project instructions | both |
| `/update` | | Show the installed and the newest version; asks the package index every time you run it | both |
| `/keys` | | Show the terminal UI's keys and how to change them ([`[keys]`](#keys)) | TUI |

### Models and roles

| Command | Aliases | Meaning | Where |
|---|---|---|---|
| `/model` | `/m` | Pick the model | both |
| `/provider list [--offline]` | `/providers` | The provider presets | both |
| `/provider add <preset> [model] [URL] [--name N]` | | Add a hosted provider, local runtime or OAA gateway (gateway options as on the command line) | both |
| `/provider rm <preset>` | `/provider remove` | Remove a preset's models | both |
| `/custom list` | `/custom` | The `[[custom_models]]` entries | both |
| `/custom add <name> <endpoint> [model_id] [--ctx <tokens>]` | `--context-window` for `--ctx` | Register a keyless OpenAI-compatible endpoint (typically local); `--ctx` sets its context window | both |
| `/custom rm <name>` | `/custom remove` | Remove an entry | both |
| `/roles` | `/role`, `/role list` | Show the role → model mapping | both |
| `/role set <name> <model>` · `/role unset <name>` | | Map or unmap a role | both |
| `/role run <name> <task…>` | | Run a one-shot sub-agent on the role's model | both |
| `/orchestrate on\|off` | | Top-level agent on the `orchestrator` model, delegating to role-tagged sub-agents | both |

See [model roles](getting-started.md#model-roles-and-orchestrator-roles-orchestrate).

### Working on code

| Command | Aliases | Meaning | Where |
|---|---|---|---|
| `/plan` | `/p` | Toggle plan mode: read and plan, no edits or commands until you approve | both |
| `/autoplan on\|off` | | Let the agent enter plan mode by itself for complex tasks | both |
| `/verify on\|off` | | Run the test command after edits and feed failures back | both |
| `/verify set <cmd>` | | Set the test command (empty: auto-detect pixi, npm, cargo, pytest, make) | both |
| `/verify run` | | Run the test command now | REPL |
| `/maxsteps <N>` | | Tool calls per turn before the agent stops and waits | both |
| `/todos` | `/todo` | Show the agent's todo list | both |
| `/tasks` | | Show the task list | TUI |
| `/clarify on\|off` | | Let the agent ask clarifying questions when a request is ambiguous | both |
| `/wizard` | `/w` | Run the question wizard | TUI |
| `/undo` | `/u` | Revert the agent's last file change (repeatable) | both |
| `/think on\|off\|show\|hide` | | Show or suppress the model's reasoning; `show` prints it in full, `hide` a one-line summary | both |
| `/think effort low\|medium\|high` | | Set `[harness] thinking_effort`: the `reasoning_effort` sent to models marked `reasoning = true` (and read by provider plugins that support it) | REPL |

Details: [the agent harness](harness.md).

### Approvals and safety

| Command | Aliases | Meaning | Where |
|---|---|---|---|
| `/mode [approve\|auto\|plan]` | | Show or set the mode ([modes](harness.md#modes-approve-auto-and-plan)) | both |
| `/auto [on\|off]` | | Toggle auto mode | both |
| `/bypass` | `/by` | Approve every tool action automatically, this session only | both |
| `/safeguards` | `/sg` | Ask for approval again; `/safeguards always` also clears a stored `bypass` | both |
| `/guard readonly on\|off` | | Refuse every write, edit, mutating command or external tool | both |
| `/hooks` · `/hooks reload` | | List your hooks; re-read them from `config.toml` | both |
| `/sandbox` | | Show whether this session runs in a sandbox, and its profile | both |
| `/secrets list` · `get NAME` · `set NAME VALUE` · `rm NAME` | | The secret store from inside a session (`get` shows a masked value; prefer `wolfgang secrets set`, as a typed value stays in the transcript) | both |

### Privacy controls (`/guard`, alias `/guardian`)

| Command | Meaning |
|---|---|
| `/guard` · `/guard status` | What is on, the guard model, how many values were masked, triage and prompt-guard state |
| `/guard pii on\|off` | Mask personal data before it reaches a model |
| `/guard pii llm on\|off` | Add a pass with the local guard model for names, addresses, organisations |
| `/guard pii map` | Show this session's placeholders and the values they stand for (on your machine only) |
| `/guard triage on\|off` | Classify each turn; keep private turns on a private model (off also ends a private session) |
| `/guard prompt on\|off` | Score each turn with the local prompt-injection classifier |
| `/guard prompt action flag\|block` | On a hit, flag it for the gateway to judge, or refuse here |
| `/guard prompt confirm on\|off` | Put a hit to the local guard model before acting on it |
| `/guard prompt threshold <0-1>` | Score at or above which a turn is a hit (default 0.9) |
| `/guard prompt models` | The available classifier models |
| `/guard prompt model <preset\|dir>` | Choose a classifier model, or a directory with your own |
| `/guard prompt download [preset]` | Download a classifier model, every file hash-checked |
| `/guard prompt verify` | Re-check the model files against their pinned hashes |
| `/guard prompt test <text>` | Score any text |
| `/guard prompt log` · `log verify` · `log sync` | The local refusal log; check its chain and signatures; report pending refusals to the gateway |

All of these work in both front ends. Details: [Guardian](guardian.md).

### Memory and code search

| Command | Aliases | Meaning | Where |
|---|---|---|---|
| `/memory` | | Memory files and status | both |
| `/memory add <text>` | | Save a note | both |
| `/memory search <query>` | | Search memory | both |
| `/memory forget <id\|text>` | | Delete a note | both |
| `/memory reflect <topic>` | | Gather what memory knows about a topic | both |
| `/memory prune [older <days>] [apply]` | | Find stale notes; delete them with `apply` | both |
| `/memory consolidate [apply]` | | Merge near-duplicate notes with the model; write with `apply` | both |
| `/memory graph [html]` | | Export the link graph (DOT, or HTML) | both |
| `/memory stats` | `/memory status` | Graph memory statistics | both |
| `/memory backend auto\|zettel\|flat\|none` | | Choose the memory backend | both |
| `/memory auto on\|off` | | Recall relevant memory into every turn | both |
| `/memory show` | | Print the pinned memory files as loaded | both |
| `/memory edit` | | Open the project's `WOLFGANG.md` in `$EDITOR` | REPL |
| `/memory provider <name> [model]` · `/memory provider openai-compat <base_url> [model]` | | Choose the embedding provider | REPL |
| `/index` · `/index status` | | Build the project's code index; show its size | both, with the graph memory installed |
| `/rag on\|off` | | Switch the `code_search` tool on or off | both, with the graph memory installed |

Details: [the agent harness](harness.md).

### Skills, tools and images

| Command | Aliases | Meaning | Where |
|---|---|---|---|
| `/skill list` | `/skills list` | Skills and their state | both |
| `/skill enable\|disable\|mandatory <name>` | | Switch a skill on, off, or always-on | both |
| `/skill autoload on\|off` | | Load skills whose triggers match the first or the latest message | both |
| `/skill knowledge <name>` | | Index a skill's knowledge files into memory | both |
| `/skill run <name> [task…]` | | With a task: run the skill as a restricted sub-agent; without: show its instructions | both |
| `/mcp list` · `/mcp health` | | MCP servers; check they answer | both |
| `/mcp tools [server]` | | MCP tools | TUI |
| `/mcp resources <server>` · `/mcp prompts <server>` | | A server's resources and prompt templates | both |
| `/smcp list` | `/smcp ls` | SMCP servers | both |
| `/smcp add <name> <wss-url> [api_key] [key=value …]` | | Add an SMCP server (`api_key=`, `secret_key=`, `jwt_secret=`, `node_id=`, `smcp_path=`, `mode=`) | both |
| `/smcp rm <name>` | `/smcp remove` | Remove one | both |
| `/smcp health` · `/smcp tools [server]` | | Check servers; list their tools | both |
| `/image <path>` | | Attach an image to the next message | TUI |
| `/paste` | `/pasteimg` | Attach the image on the clipboard | TUI |
| `/images` · `/images list` · `/images clear` | | Count or drop pending attachments | TUI |

Details: [the agent harness](harness.md).

### Gateway evidence

| Command | Meaning |
|---|---|
| `/receipts` | How many gateway receipts are kept per gateway, and how many were refusals |
| `/receipts policy` | The policy the current gateway model's signed statement says governs you: its hash, which your receipts must name, and the document itself when the gateway gives it |
| `/receipts audit <ledger.jsonl> --pubkey <hex> \| --host <h> [--slice \| --tenant <id>] [--rotations <file>]` | Check a gateway's ledger export against your receipts; `--host` uses the key pinned for that gateway |
| `/receipts posture <attestation.json> --pubkey <hex> \| --host <h> [--ledger <ledger.jsonl>]` | Check a gateway's signed posture statement, and its binding to the ledger |

Details: [Working with an OAA gateway](gateway.md).

### Connection commands of provider plugins

`/refresh` (`/r`), `/reauth` (`/re`), `/relogin` (`/login`), `/api [toggle|agent|rest]`,
`/conns` (`/connections`, `/conn`) and `/conn <name>` (in the terminal UI also `/c <name>`)
belong to provider plugins with named connections and their own sign-in. None is bundled;
ordinary hosted APIs do not need them.

---

## Keyboard shortcuts

**Terminal UI**

| Key | Action |
|---|---|
| Enter | Send |
| Shift+Enter | New line |
| Up / Down | Previous / next input (on the first or last line); move in the command list |
| Tab | Accept the highlighted slash command |
| Esc | Close a panel, or stop the running answer |

These keys can be changed under [`[keys]`](#keys) (`/keys` shows the ones in effect):

| Key (`[keys]` name) | Action |
|---|---|
| Shift+Tab or Ctrl+P (`mode`) | Cycle the mode: Approve → Auto → Plan; while bypass is on, back to Approve |
| Ctrl+T (`model`) | Pick the model |
| Ctrl+Y (`connection`) | Pick a connection (only with a provider plugin that has connections) |
| Ctrl+L (`clear`) | Clear the conversation (also ends a private session) |
| Ctrl+V (`paste_image`) | Attach the image on the clipboard |
| Ctrl+Alt+C (`copy`) | Copy the selected text or message |
| Ctrl+D (`quit`) | Quit |

In the VS Code or VSCodium terminal, Ctrl+P opens the editor's Quick Open and never reaches
Wolfgang; Shift+Tab does.

**Plain REPL**: Tab completes slash commands; Up/Down recall earlier input; Ctrl+C stops the
running answer and asks what to do instead; Ctrl+L clears the screen; Ctrl+D quits.

---

## Configuration (`config.toml`)

The file is `~/.wolfgang/config.toml` (`$WOLFGANG_HOME/config.toml`). Every value below is the
default: write only the keys you change. Most can also be set with the slash commands above, which
save them here. Secrets are written as `${secret:NAME}` ([getting started](getting-started.md)).

### Top level

| Key | Default | Meaning |
|---|---|---|
| `default_model` | `""` | The model used at start (set by `/m`) |
| `show_thinking` | `false` | Show the model's reasoning in full (`/think show`) |
| `thinking_enabled` | `true` | Show reasoning at all (`/think on\|off`) |
| `api_mode` | `"agent"` | Used by provider plugins with an API mode only |

### `[[custom_models]]`

One table per model; fields in [getting started](getting-started.md#custom_models-fields).
Gateway fields (`secure`, `malgra_instance_pubkey`, `malgra_require_receipt`,
`malgra_channel_min`, `jwt_*`, `handshake_secret`, `accept_guard_hosted`) in
[gateway.md](gateway.md).

### `[auto_discover]` and `[[auto_discovered_models]]`

Written by `--auto-discover`. `endpoints` holds the saved server URLs; `embedding_endpoint` and
`embedding_model` the embedding model found there. `[[auto_discovered_models]]` has the same
fields as `[[custom_models]]` and is loaded only while `--auto-discover` is given.

### `[roles]`

Role name → `[[custom_models]]` name. Known roles: `architect`, `coder`, `reviewer`, `summarizer`
(history compaction), `orchestrator`, `guard` (local guard model), `private` (serves private
turns). Any other name can be used with `/role run` and in `[guardian]` routing.

### `[harness]`

| Key | Default | Meaning |
|---|---|---|
| `max_steps` | `25` | Tool calls per turn (`/maxsteps`) |
| `retry_attempts` | `3` | Retries after a transient API error |
| `parallel_tools` | `true` | Run independent read-only tools at the same time |
| `max_parallel` | `4` | How many at once |
| `checkpoints` | `true` | Snapshot files before changes, for `/undo` |
| `verify_enabled` | `false` | Run the test command after edits (`/verify`) |
| `verify_command` | `""` | The test command; empty: auto-detect |
| `verify_max_retries` | `2` | Fix attempts after failing tests |
| `verify_timeout` | `600` | Seconds the test command may run |
| `auto_plan` | `true` | Steer the model to plan mode for complex tasks |
| `start_mode` | `"approve"` | The mode a session starts in: `approve`, `auto` or `plan` (`--auto` wins) |
| `todos` | `true` | Steer the model to keep a todo list |
| `clarify` | `true` | Steer the model to ask when a request is ambiguous |
| `skill_autoload` | `true` | Load skills whose triggers match the first or the latest message |
| `compaction_enabled` | `true` | Summarise old turns when the history grows |
| `compaction_threshold_chars` | `400000` | History size that triggers it (a model's `context_window` takes precedence) |
| `orchestrator` | `false` | Orchestrator mode (`/orchestrate`) |
| `thinking_effort` | `"medium"` | `low`, `medium`, `high`: the `reasoning_effort` sent to models with `reasoning = true` (a model's own `reasoning_effort` wins) |
| `shell_env_drop` | `[]` | Further environment variables shell commands must not see |
| `shell_env_keep` | `[]` | Variables to pass on although the configuration reads a secret from them |
| `bypass` | `false` | Legacy: a stored `true` is cleared at start, with a warning; bypass is per session |

**Shell commands and secrets.** A shell command the agent runs gets Wolfgang's environment without
Wolfgang's own secrets: the secret store's passphrase and key file, and every variable the
configuration reads a secret from (`${secret:NAME}` and `env:NAME` in `config.toml` and the
extension files). `shell_env_drop` removes further variables; `shell_env_keep` leaves one in when
a command needs it. Other variables (for example a `GH_TOKEN` you exported for `gh`) are passed on.

### `[guardian]`

Personal-data masking, read-only mode, triage and the prompt guard; all off by default. Meaning
and examples: [Guardian](guardian.md).

| Key | Default | Meaning |
|---|---|---|
| `pii` | `false` | Mask personal data |
| `pii_llm` | `false` | Add the guard model's pass for names, addresses, organisations |
| `pii_scope` | `["tool_result", "user", "memory"]` | Which text is masked |
| `readonly` | `false` | Read-only mode |
| `readonly_allow_tools` | `[]` | `mcp__…`/`smcp__…` tools still allowed in read-only mode |
| `bash_llm` | `true` | In read-only mode, let the guard model judge unclear shell commands (else they are refused) |
| `role` | `"guard"` | The `[roles]` name of the guard model |
| `auto_role` | `""` | Auto mode: the `[roles]` name of the model that checks tool calls; empty = the model you work with |
| `auto_timeout` | `30` | Auto mode: seconds to wait for the check; a slower check asks you |
| `triage` | `false` | Classify every turn |
| `triage_llm` | `true` | Use the guard model for triage (else patterns only) |
| `private_role` | `"private"` | The `[roles]` name that serves private turns |
| `private_transports` | `["local_ollama", "malgra"]` | Kinds of endpoint allowed to see private turns (a model's own `private` field overrides) |
| `private_sticky` | `"session"` | How long privacy holds: `session` (until `/clear`) or `turn` |
| `privacy_threshold` | `"confidential"` | `internal`, `confidential` or `restricted`: the level that counts as private |
| `complex_role`, `simple_role` | `""` | Roles for high- and low-complexity turns (empty: no routing) |
| `intent_roles` | `{}` | Intent → role, e.g. `{ review = "reviewer" }` |
| `on_security` | `"warn"` | High-risk turn: `warn`, `local`, `readonly` or `block` |
| `prompt_guard` | `false` | Score each turn for prompt injection |
| `prompt_guard_model` | `"fortress-xs"` | Classifier preset (`fortress-xs`, `neuraltrust-small`, `protectai-v2`) or a directory |
| `prompt_guard_threshold` | `0.9` | Hit threshold |
| `on_injection` | `"flag"` | `flag` (the gateway decides) or `block` (refused here) |
| `prompt_guard_confirm` | `false` | Ask the guard model to confirm a hit first |
| `prompt_guard_threads` | `2` | CPU threads for the classifier |
| `prompt_guard_log` | `""` | Refusal log path (empty: `~/.wolfgang/guard/refusals.jsonl`) |

### `[content_guard]`

Scans tool output, recalled memory and tool descriptions for injected instructions. On by
default with built-in patterns.

| Key | Default | Meaning |
|---|---|---|
| `provider` | `"simulated"` | `simulated` (built-in patterns), `classifier` (patterns plus the prompt-guard model), `null` (off) |
| `threshold` | `0.8` | Score at or above which an item counts as injected |
| `on_block` | `"drop"` | Recalled memory over the threshold: `drop` it, or `flag` it and keep it |
| `on_tool_result` | `"auto"` | Tool output over the threshold: `auto` (external tools withheld, built-in tools kept and marked as data), `flag` (always kept, marked), `withhold` (always withheld) |
| `model`, `threads` | `""`, `2` | With `classifier`: the model (empty: the default preset) and CPU threads |

### `[memory]`

| Key | Default | Meaning |
|---|---|---|
| `backend` | `"auto"` | `auto` (graph memory when installed, else flat files), `zettel`, `flat`, `none` |
| `embedding_provider` | `""` | Empty: Ollama's embedding model when one is running, else offline TF-IDF; or `openai-compat`, `ollama`, `openai`, `voyage`, `cohere`, `tfidf`, `sentence-transformers` |
| `embedding_model` | `""` | e.g. `nomic-embed-text` |
| `embedding_base_url` | `""` | The `/v1` base for `openai-compat` |
| `recall_auto` | `false` | Recall relevant memory into every turn (`/memory auto`) |
| `recall_tokens` | `1500` | Token budget for recalled memory |
| `max_zettels` | `5000` | Most notes kept |
| `connection_threshold` | `0.25` | Link threshold between notes |
| `persist_dir` | `""` | Where graph memory lives (empty: `~/.wolfgang/memory/zettel`) |
| `index_backend` | `"embedding"` | `embedding`, `hybrid` (TF-IDF plus embeddings) or `faiss` (large memories) |
| `faiss_index` | `"hnsw"` | With `faiss`: `flat` or `hnsw` |
| `importance_half_life_days` | `0` | Let unused notes fade (0: never) |
| `reinforcement` | `0.0` | Above 0: recalled notes gain importance |
| `journal` | `true` | Append-only journal for crash recovery |

### `[code_rag]`

The code index behind `/index` and the `code_search` tool (needs the graph memory).

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | `/rag on\|off` |
| `allow_remote_embeddings` | `false` | Allow a remote embedding provider set in `[memory]` to receive code; otherwise the index uses offline TF-IDF |
| `exclude` | `[]` | Further paths to leave out (`.gitignore` is respected) |
| `chunk_lines`, `overlap` | `70`, `10` | Chunk size and overlap in lines |
| `max_file_bytes`, `max_files`, `max_chunks` | `256000`, `4000`, `8000` | Limits |
| `refresh_cap` | `50` | Files re-indexed per search when they changed |

### `[lakesh]`

Read-only SQL over lakehouses and databases ([harness.md](harness.md)).

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | `false` removes the `lakesh_*` tools |
| `config_path` | `""` | lakesh's configuration (empty: lakesh's own lookup, `$LAKESH_CONFIG` or `~/.config/lakesh/config.toml`) |
| `default_profile` | `""` | Empty: the lakesh configuration's `default` |
| `allow_writes` | `false` | Allow statements other than reads |
| `max_rows` | `1000` | Rows per query (at most 10000) |
| `harden_engine` | `true` | Switch DuckDB's local file access off after `ATTACH` and lock its settings |
| `allowed_paths` | `[]` | Local directories a catalogue with data on this machine may read |

### `[keys]`

The terminal UI's keys. Each entry names an action and its key; several keys are comma-separated,
and `""` leaves an action without a key. Restart Wolfgang after a change; `/keys` shows the keys in
effect, and a key that is not a key, or that the editor keeps for itself, is reported at start.

```toml
[keys]
mode = "f2"              # instead of Shift+Tab / Ctrl+P
model = "ctrl+t,f3"
copy = ""                # no key
```

| Name | Default | Action |
|---|---|---|
| `mode` | `"shift+tab,ctrl+p"` | Cycle the mode |
| `model` | `"ctrl+t"` | Pick the model |
| `connection` | `"ctrl+y"` | Pick a connection |
| `clear` | `"ctrl+l"` | Clear the conversation |
| `quit` | `"ctrl+d"` | Quit |
| `copy` | `"ctrl+alt+c"` | Copy the selected text or message |
| `paste_image` | `"ctrl+v"` | Attach the image on the clipboard |

Keys are written like `ctrl+t`, `alt+m`, `ctrl+shift+x`, `shift+tab`, `f2` or `escape`. Editor
terminals keep some keys for themselves: VS Code and VSCodium take Ctrl+P, Ctrl+Shift+P, F1,
Ctrl+E, Ctrl+J, Ctrl+Q and Ctrl+\` (and more, see the editor's
`terminal.integrated.commandsToSkipShell` setting).

### Other sections

| Section | Keys | Meaning |
|---|---|---|
| `[update]` | `check = true`, `auto = "off"` | The daily update check; `auto = "patch"` installs verified patch releases ([updates](updates.md)) |
| `[[hooks.<event>]]` | `matcher`, `command`, `timeout` | Your own commands on `pre_tool`, `post_tool`, `session_start`, `session_end`, `user_prompt_submit` ([SANDBOX.md](SANDBOX.md)) |
| `[plugins]` (alias `[providers]`) | `modules = []` | Extra plugin modules to load |
| `[smcp]` | `path = ""` | Use an external SMCP checkout instead of the built-in client ([SECURITY.md](../SECURITY.md)) |

---

## Environment variables

| Variable | Meaning |
|---|---|
| `WOLFGANG_HOME` | Wolfgang's folder (default `~/.wolfgang`) |
| `WOLFGANG_LOG` | Log file (default `~/.wolfgang/wolfgang.log`; it does not follow `WOLFGANG_HOME`) |
| `WOLFGANG_DEBUG=1` | Debug detail in the log, including HTTP metadata |
| `MODEL` | Use this model; like `-m`, makes `[roles]` inert |
| `WOLFGANG_SECRETS_PASSPHRASE`, `WOLFGANG_SECRETS_KEY_FILE` | Unlock the secret store without a prompt |
| `XDG_CONFIG_HOME` | Where the store's default keyfile is looked for (`$XDG_CONFIG_HOME/wolfgang/secrets.key`, default `~/.config`) |
| *any `NAME`* | A `${secret:NAME}` reference is resolved from the environment first, e.g. `OPENAI_API_KEY` |
| `WOLFGANG_NO_UPDATE_CHECK=1` | No daily update check |
| `WOLFGANG_UPDATE_INDEX` | Read releases from a PyPI mirror ([updates](updates.md)) |
| `WOLFGANG_MODEL_DIR` | Where prompt-guard models are kept (default `$WOLFGANG_HOME/models`) |
| `WOLFGANG_ALLOW_SENSITIVE_PATHS=1` | Let the file tools read and write credential paths |
| `WOLFGANG_ALLOW_PLAINTEXT_WS=1` | Allow unencrypted `ws://` SMCP to another host (trusted networks only) |
| `WOLFGANG_DISABLED_TOOLS` | Comma-separated tools to hide and refuse (sandbox profiles set it) |
| `WOLFGANG_FORCE_NO_BYPASS=1` | Refuse `/bypass`, `--bypass` and Bypass mode (sandbox profiles set it) |
| `SMCP_PATH` | An external SMCP checkout, like `[smcp] path` |
| `EDITOR` | Editor for `/memory edit` (default `vi`) |

Gateway sign-in variables (`WOLFGANG_ALLOW_STATIC_ID_TOKEN`, `WOLFGANG_ALLOW_MOCK_IDP_LOGIN`) are
described in [gateway.md](gateway.md).

---

## Files in `~/.wolfgang`

| Path | What it is |
|---|---|
| `config.toml` | The configuration |
| `MEMORY.md` | Your global instructions, loaded into every session |
| `memory/MEMORY.md` | Notes the agent saves (first 200 lines loaded); `memory/zettel/` the graph memory |
| `system_prompt.md` | Replaces the built-in system prompt when present |
| `extensions/mcp.json`, `extensions/smcp.json` | MCP and SMCP servers ([harness.md](harness.md)) |
| `extensions/skills.json` | Extra skill folders ([harness.md](harness.md)) |
| `extensions/permissions.json` | Your "Always allow" approvals; delete an entry to revoke it. Ignored when other users can write the file |
| `secrets/` | The encrypted secret store |
| `receipts.jsonl`, `malgra_keys.json` | Kept gateway receipts and pinned gateway keys |
| `smcp_server_keys.json`, `smcp_identity.key` | Pinned SMCP server keys and this agent's SMCP identity |
| `guard/` | Prompt-guard refusal log; the guard service's key and `guard.toml` |
| `models/` | Downloaded prompt-guard models |
| `code_index/` | Code indexes, one per project |
| `sandboxes/`, `sandbox-state/`, `sandbox_launcher.key` | Sandbox profiles, run state and the launcher's signing key |
| `history`, `tui_prompt_history.jsonl` | Input history of the REPL and the terminal UI |
| `tasks.json` | The todo list of each project folder, and tasks |
| `update-check.json` | The last update check |
| `wolfgang.log` | The log (see `WOLFGANG_LOG`) |

`WOLFGANG.md` in a project folder holds that project's instructions (`/init` writes one). The
agent's write and edit tools refuse Wolfgang's own control files even with approval: the
configuration, `extensions/`, hooks, sandbox profiles, skills, plugins, `system_prompt.md`, the
secret store, pinned keys, guard keys and `receipts.jsonl`. Edit them yourself.

---

## Tools the model can call

The model works through these tools; mutating ones ask for approval first. Details in
[the agent harness](harness.md).

| Tools | For |
|---|---|
| `read`, `glob`, `grep`, `ls` | Reading and finding files |
| `write`, `edit`, `bash` | Changing files and running commands |
| `enter_plan_mode`, `exit_plan_mode`, `ask_user_question`, `todo_write` | Planning, asking, tracking work |
| `web_search` | Searching the web |
| `subagent`, `skill` | Delegating to a sub-agent; loading or running a skill |
| `memory_write`, `recall`, `forget`, `memory_reflect`, `memory_prune`, `memory_consolidate` | Memory |
| `code_search` | The code index (with the graph memory) |
| `lakesh_query`, `lakesh_profiles` | lakesh (when installed) |
| `mcp__<server>__<tool>`, `smcp__<server>__<tool>` | Tools of connected MCP and SMCP servers |

`/help` lists the tools available in your session.
