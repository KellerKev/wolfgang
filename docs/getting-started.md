# Getting started and models

## Quick start

Requires Python 3.12 or later.

```bash
uv tool install wolfgang-agent      # or: pipx install wolfgang-agent

wolfgang                            # the terminal UI
wolfgang --no-tui                   # …or the plain REPL
```

The package is `wolfgang-agent` (the name `wolfgang` on PyPI belongs to another project); the
command is `wolfgang`. Two optional layers are not on PyPI and are added to the same environment
when wanted: the graph memory and lakesh.

```bash
uv tool install wolfgang-agent \
  --with "zettelkasten-memory @ git+https://github.com/KellerKev/zettelkasten-memory.git" \
  --with "lakesh @ git+https://github.com/KellerKev/lakesh.git"
```

From a checkout instead (for working on Wolfgang, with [pixi](https://pixi.sh)):

```bash
git clone https://github.com/KellerKev/wolfgang.git && cd wolfgang
pixi install
pixi run start                      # or: pixi run cli
```

New releases: see [updates](updates.md).

An [OAA](https://github.com/KellerKev/OAA) gateway in front of your models: `wolfgang provider add oaa-gateway <gateway URL>`
([details](gateway.md#connect-in-one-command)).

### Working on your own project

Wolfgang works in the directory it is started from:

```bash
cd ~/code/my-project
wolfgang
```

or name the project directly: `wolfgang --project ~/code/my-project` (`-C` for short).

### A local model in 30 seconds

```bash
# 1. Run a model locally (example: Ollama)
ollama run qwen2.5-coder
```

```text
# 2. Inside Wolfgang, register it and make it the default
/custom add local-coder http://localhost:11434/v1 qwen2.5-coder
/m            # pick "local-coder"
```

The header should read `🐺 Wolfgang · local · local-coder …`. No cloud connection is
required. On first run with nothing configured, Wolfgang auto-detects a running Ollama
and walks you through it — rerun anytime with `/setup`.

### Auto-discovering local models (`--auto-discover`)

Running a server that exposes **many** models behind one OpenAI-compatible endpoint —
e.g. a **llama.cpp router** (`llama-server --models-preset …`), vLLM, or LM Studio?
Discover them all in one shot:

```bash
wolfgang --auto-discover http://localhost:8092/v1   # first time: pass the URL
wolfgang --auto-discover                            # later: reuses saved endpoint(s)
```

This queries the endpoint's `/v1/models` and writes a dedicated **`[[auto_discovered_models]]`**
block to `~/.wolfgang/config.toml` (each entry carries honored `temperature` / `max_tokens`
starting points). Those models are loaded **only while the `--auto-discover` flag is set** —
without it, Wolfgang uses just your regular `[[custom_models]]`. Copy any entry into
`[[custom_models]]` to keep it permanently. Nothing is hardcoded; the endpoint is whatever
you pass (and is remembered under `[auto_discover]`).

The discovered **embedding** model (e.g. `nomic-embed-text`) is recorded too, so graph
memory uses real embeddings via the router while `--auto-discover` is active — or wire it
explicitly: `/memory provider openai-compat http://localhost:8092/v1 nomic-embed-text`.

---

## Model backends

Every backend is registered as a `[[custom_models]]` entry in `~/.wolfgang/config.toml`
(or via `/custom add`). The backend is auto-classified from the endpoint and the
`backend` field.

| Backend | `backend =` | Cloud account? | Tool calling |
|---------|-------------|----------------|--------------|
| **Local** (Ollama / LM Studio / vLLM) | `ollama` (or omit) | No | Yes |
| **OpenAI-compatible** | `openai` | No | Yes |
| **Anthropic-compatible** | `anthropic` | No | Yes |
| **[OAA gateway](gateway.md)** (secure proxy) | `malgra` | No | Yes |

```toml
# Local (Ollama / LM Studio / vLLM)
[[custom_models]]
name     = "local-coder"
endpoint = "http://localhost:11434/v1"
backend  = "ollama"
model_id = "qwen2.5-coder"

# OpenAI-compatible
[[custom_models]]
name     = "gpt"
endpoint = "https://api.openai.com/v1"
backend  = "openai"
model_id = "gpt-4o"
api_key  = "sk-…"

# Anthropic-compatible
[[custom_models]]
name     = "claude"
endpoint = "https://api.anthropic.com"
backend  = "anthropic"
model_id = "<a current Claude model id>"
api_key  = "${secret:ANTHROPIC_API_KEY}"   # wolfgang secrets set ANTHROPIC_API_KEY
```

Hosted backends are added as provider plugins: a Python module installed next to Wolfgang and
named in `[plugins] modules` (in a checkout, a folder in `wolfgang/plugins/`); each brings its own
auth and tools. Switch models any time with `/m`, or set the `MODEL` env var.

### Provider presets (`/provider`)

Skip the hand-written TOML: `/provider add <name>` onboards a provider in one step —
API key into the **encrypted secret store** (config only ever holds `${secret:NAME}`
references), models discovered live from the provider, `[[custom_models]]` entries
written with best-practice params.

```
/provider list                     # catalog, grouped: Local / EU-hosted / Hosted
/provider add openrouter           # one key → hundreds of models (aggregator)
/provider add mistral              # EU-hosted: Mistral (FR), scaleway (FR), nebius (EU)
/provider add ollama               # local runtimes: ollama, lmstudio, vllm, llamacpp, mlx
/provider rm openrouter            # remove the preset's models (secret is kept)
```

- **Keys**: resolved env-first (`export OPENROUTER_API_KEY=…` works with no store at all),
  else the encrypted store; the CLI prompts once and stores it. Keys are never written to
  `config.toml` in plaintext.
- **EU sovereignty**: `mistral`, `scaleway`, `nebius` are tagged EU-hosted in
  `/provider list` — pair them with local runtimes for a fully European or fully
  on-device stack.
- **Local runtimes** get actionable setup hints: Ollama's silent 4096 `num_ctx`
  truncation, llama.cpp's `--jinja` for tool calls, vLLM's `--enable-auto-tool-choice`.
- Scriptable: `wolfgang provider add openrouter qwen/qwen3-coder-plus --key-stdin`.
- Presets carry `endpoint`/`backend`/`api_key`/`extra_headers` only. A hosted
  [OAA gateway](gateway.md#hosted-gateway-api-key-bearer--your-own-attestation-key) also needs
  the attestation key fields (`jwt_key_file`/`jwt_sub`), so it is written by hand as a
  `[[custom_models]]` entry rather than via `/provider add`.

### Model roles & orchestrator (`[roles]`, `/orchestrate`)

Route different work to different models — a big model for architecture, a local one
for code, a small one for summaries. Off by default; zero config change for existing
setups.

```toml
[roles]                       # values are [[custom_models]] names
architect  = "mistral-large"  # design/planning subagents
coder      = "local-coder"    # implementation subagents
reviewer   = "gpt-oss-120b"   # verification subagents
summarizer = "small-fast"     # history compaction (a cheap model saves real money)
orchestrator = "big-model"    # top-level model in orchestrator mode
```

- `/roles`, `/role set <name> <model>`, `/role run <name> <task…>` (one-shot sub-agent).
- The model can delegate itself: `subagent(role="architect", prompt=…)` — the role changes
  **only the model**, never the tool set or the permission gates, and the result carries an
  auditable `[subagent … · model=…]` header.
- `/orchestrate on` puts the top-level agent on the `orchestrator` role's model and steers
  it to decompose work into role-tagged subagents (architect → coder → reviewer).
- A role pointing at a `malgra` backend keeps the full attested-inference path.
- The `MODEL` env var pin stays absolute: when set, roles are inert (CI/debugging).
