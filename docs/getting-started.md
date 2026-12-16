# Getting started and models

This page takes you from installing Wolfgang to a working model: a hosted provider, a model on
your own machine or servers, or an OAA gateway. All three are equally supported, and you can use
several at once.

## Install

Requires Python 3.12 or later on Linux or macOS. [uv](https://docs.astral.sh/uv/) fetches a
suitable Python for you; pipx works too.

```bash
uv tool install wolfgang-agent      # or: pipx install wolfgang-agent
wolfgang --help                     # options and subcommands
wolfgang --version
```

The package is `wolfgang-agent` (the name `wolfgang` on PyPI belongs to another project); the
command is `wolfgang`. New releases: see [updates](updates.md).

Two optional layers are not on PyPI. Add them to the same environment when you want them:

- **Graph memory** ([Zettelkasten memory](https://github.com/KellerKev/zettelkasten-memory),
  private, linked long-term memory for agents): notes the agent links and recalls across
  sessions, and the `/index` code search.
- **lakesh**: read-only SQL over lakehouses and databases (Iceberg, DuckLake, DuckDB, files).

```bash
uv tool install wolfgang-agent \
  --with "zettelkasten-memory @ git+https://github.com/KellerKev/zettelkasten-memory.git" \
  --with "lakesh @ git+https://github.com/KellerKev/lakesh.git"
```

To work on Wolfgang itself, use a checkout with [pixi](https://pixi.sh) (see
[CONTRIBUTING.md](../CONTRIBUTING.md)):

```bash
git clone https://github.com/KellerKev/wolfgang.git && cd wolfgang
pixi install
pixi run start                      # the terminal UI; `pixi run cli` for the plain REPL
```

### The setup script

`scripts/setup.sh` does the install and the provider setup in one go, on Linux and macOS:

```bash
curl -fsSLO https://raw.githubusercontent.com/KellerKev/wolfgang/main/scripts/setup.sh
sh setup.sh ollama                  # local Ollama: adds a pulled model (offers to pull gpt-oss:20b)
sh setup.sh ollama-cloud            # Ollama's hosted models: asks for the key, adds the recommended ones
sh setup.sh openai                  # asks for the key; adds OpenAI's newest GPT model
sh setup.sh openai --model gpt-5    # a model you choose
sh setup.sh anthropic               # asks for the key; adds Claude Sonnet, Opus and Haiku
sh setup.sh anthropic --model claude-opus-5-5
sh setup.sh gemini                  # asks for the Google AI Studio key; adds the newest Gemini model
sh setup.sh groq                    # asks for the Groq key; adds gpt-oss-120b
sh setup.sh mistral                 # asks for the Mistral key; adds Mistral Large (EU-hosted)
sh setup.sh openrouter              # asks for the OpenRouter key; adds DeepSeek, GLM, Kimi and Qwen
sh setup.sh openrouter --model anthropic/claude-opus-5.5   # any model OpenRouter routes to
```

To keep the key off the screen and out of your shell history, hand it over in the provider's
environment variable, for example from a password manager:

```bash
OPENAI_API_KEY="$(pass show openai)" sh setup.sh openai --yes
ANTHROPIC_API_KEY="$(security find-generic-password -s anthropic -w)" sh setup.sh anthropic   # macOS Keychain
GEMINI_API_KEY="$(pass show gemini)" sh setup.sh gemini --yes
OPENROUTER_API_KEY="$(pass show openrouter)" sh setup.sh openrouter --yes
```

`--yes` asks nothing: the key store gets a key file. Any other preset works the same way
(`wolfgang provider list`).

What it does:

1. Installs Wolfgang with uv (or pipx) when the `wolfgang` command is missing. Without either,
   it offers to install uv first. `--no-install` stops instead.
2. Takes the API key from the provider's environment variable (`OLLAMA_API_KEY`, …), or asks for
   it without showing it. `--key KEY`, or the key as second argument (`sh setup.sh ollama <key>`
   chooses Ollama Cloud), works too, but stays in your shell history.
3. On first use, asks how to protect the encrypted key store: a key file only you can read
   (Wolfgang then starts without asking) or a passphrase (asked at every start). `--yes` takes the
   key file and asks nothing else.
4. Adds the provider's recommended models (`wolfgang provider add <preset> --recommended`) and
   selects the first one. When the provider no longer offers any of them, it adds the newest model
   the provider lists instead.

Read a downloaded script before running it.

## Start Wolfgang on a project

Wolfgang works in the directory it is started from:

```bash
cd ~/code/my-project
wolfgang                            # the terminal UI
wolfgang --no-tui                   # the plain REPL (line-based, scriptable)
```

or name the project: `wolfgang --project ~/code/my-project` (`-C` for short). From a checkout,
`pixi run --manifest-path ~/wolfgang/pixi.toml start` started inside a project works on that
project.

Pick a model with `/m` (Ctrl+T in the terminal UI) and type a task in plain words. Before a file
is written or a command run, Wolfgang shows the change or the command and asks. `/help` lists
the commands; the [reference](reference.md) lists everything.

`wolfgang -m <model>` starts with a given model for one run without changing your default.

## Choose your models

| Way | Good for | First step |
|---|---|---|
| **Hosted provider** | The strongest models with no hardware of your own | `wolfgang provider add openai` (or `anthropic`, `gemini`, `mistral`, `groq`, `openrouter`, …) |
| **Local or self-hosted** | Keeping data on your machine or network; no per-token cost | Start Ollama, LM Studio, vLLM, llama.cpp or MLX; Wolfgang finds Ollama by itself |
| **OAA gateway** | One place that checks, masks, routes and records every request, with signed evidence | `wolfgang provider add oaa-gateway <gateway URL>` |

Each model you add becomes a `[[custom_models]]` entry in `~/.wolfgang/config.toml`. When no
usable model is selected yet, the first one added becomes the current model. Switch any time
with `/m`. The privacy controls ([Guardian](guardian.md)) decide which turns may go where;
turn them on whichever models you use.

### Hosted providers (`/provider`)

A **preset** adds a provider in one step: it lists the provider's chat models live, writes the
`[[custom_models]]` entries with sensible settings, and refers to the API key as
`${secret:NAME}`, never as plain text.

```bash
wolfgang provider list                     # every preset, grouped
wolfgang provider add openai               # adds a chat model from the provider's list
wolfgang provider add anthropic <model>    # name a model id to choose it
wolfgang provider add ollama-cloud --recommended   # every recommended model at once
wolfgang provider show openai              # one preset: endpoint, key variable, recommended models
wolfgang provider rm openai                # remove the preset's models (the key is kept)
```

Inside Wolfgang the same commands start with a slash: `/provider list`, `/provider add …`,
`/provider rm …`. In the plain REPL, `/provider add` without a model offers a list to pick from.

| Preset | Provider | API key variable | Group |
|---|---|---|---|
| `openai` | OpenAI | `OPENAI_API_KEY` | Hosted |
| `anthropic` | Anthropic | `ANTHROPIC_API_KEY` | Hosted |
| `gemini` | Google Gemini (OpenAI-compatible endpoint) | `GEMINI_API_KEY` | Hosted |
| `groq` | Groq | `GROQ_API_KEY` | Hosted |
| `ollama-cloud` | Ollama Cloud (Ollama's hosted open-weight models) | `OLLAMA_API_KEY` | Hosted |
| `openrouter` | OpenRouter (one key, many models) | `OPENROUTER_API_KEY` | Hosted |
| `huggingface` | Hugging Face Inference Providers | `HF_TOKEN` | Hosted |
| `mistral` | Mistral La Plateforme (France) | `MISTRAL_API_KEY` | EU-hosted |
| `scaleway` | Scaleway Generative APIs (France) | `SCW_SECRET_KEY` | EU-hosted |
| `nebius` | Nebius AI Studio (EU data centres) | `NEBIUS_API_KEY` | EU-hosted |

`/provider list` groups the presets as Local runtimes · EU-hosted · OAA gateways · Hosted. The
EU-hosted tag is information for those who need EU residency, not a requirement.

**API keys.** A key is looked up in the environment first (`export OPENAI_API_KEY=…` needs no
store at all), then in Wolfgang's encrypted secret store.

- `wolfgang provider add …` in a shell asks for a missing key and stores it. The first time, it
  also asks for a passphrase that protects the store.
- In the terminal UI, `/provider add` does not ask: export the key or run
  `wolfgang secrets set OPENAI_API_KEY` first.
- With keys in the store, Wolfgang asks for the store's passphrase once at start. To skip the
  prompt, set `WOLFGANG_SECRETS_PASSPHRASE` or `WOLFGANG_SECRETS_KEY_FILE`, or put a keyfile at
  `~/.config/wolfgang/secrets.key` (see [SANDBOX.md](SANDBOX.md), "Secrets").
- Scripts can pipe the key in: `echo "$KEY" | wolfgang provider add openrouter --key-stdin`
  (with `WOLFGANG_SECRETS_PASSPHRASE` or `WOLFGANG_SECRETS_KEY_FILE` set, as there is no one to
  ask). Keys are never taken as a command-line argument.

**Any other OpenAI-compatible API** needs no preset: add a `[[custom_models]]` entry (see
[Model backends](#model-backends)) and store its key with `wolfgang secrets set NAME`.

### Local and self-hosted models

**Ollama, found automatically.** With Ollama running and nothing configured yet, Wolfgang asks
on first start which of its models to use; `/setup` repeats this at any time.

```bash
ollama pull qwen2.5-coder           # with the Ollama app or `ollama serve` running
wolfgang                            # first start: pick the model when asked
```

**Other runtimes.** Presets probe the usual port, list the loaded models and add them:

| Preset | Runtime | Default endpoint |
|---|---|---|
| `ollama` | Ollama | `http://localhost:11434/v1` |
| `lmstudio` | LM Studio | `http://localhost:1234/v1` |
| `vllm` | vLLM | `http://localhost:8000/v1` |
| `llamacpp` | llama.cpp (`llama-server`) | `http://localhost:8080/v1` |
| `mlx` | MLX (`mlx_lm.server`) | `http://localhost:8080/v1` |

```bash
wolfgang provider add vllm                          # the default endpoint
wolfgang provider add llamacpp my-model http://localhost:8081/v1  # another port
```

The presets print setup hints where a runtime needs one: Ollama's default context of 4096 tokens
truncates agent prompts silently; llama.cpp needs `--jinja` for tool calls; vLLM needs
`--enable-auto-tool-choice`. The MLX entry has tool calling off; set `tools = true` if your
`mlx_lm` supports it.

**A server on another host.** Give the preset its address:
`wolfgang provider add vllm <model> http://gpu-box:8000/v1`. The entry is written with
`backend = "local"`, so no key is asked for. An entry you write by hand for a server that is not
on this machine needs `backend = "ollama"` (or `"local"`) or an `api_key`; otherwise requests
stop with "Could not get auth for this endpoint". To let triage treat it as private, add
`private = true` ([Guardian](guardian.md)).

**By hand.** `/custom add <name> <endpoint> [model_id] [--ctx <tokens>]` registers a keyless
OpenAI-compatible endpoint, typically a local one:

```text
/custom add local-coder http://localhost:11434/v1 qwen2.5-coder --ctx 32768
/m            # pick "local-coder"
```

In the terminal UI the header then reads `🐺 Wolfgang · local-coder [Ollama/local]`. `--ctx` is the model's context
window; it sizes history compaction so requests fit. `/custom list` and `/custom rm <name>`
manage the entries. `/custom add` always writes `backend = "openai"`; for keyed or other
backends use a preset or edit `config.toml`.

**Many models behind one endpoint (`--auto-discover`).** If one server offers many models
(llama.cpp in router mode, vLLM, LM Studio), `--auto-discover` lists them all:

```bash
wolfgang --auto-discover http://localhost:8092/v1   # first time: pass the URL
wolfgang --auto-discover                            # later: the saved endpoint(s)
```

This queries `/v1/models` on every saved endpoint (a new URL is added to the saved ones under
`[auto_discover] endpoints`) and rewrites the `[[auto_discovered_models]]` block in
`config.toml`; each entry starts with `temperature = 0.7` and `max_tokens = 8192`. Those models
are loaded **only while `--auto-discover` is given**; copy an entry into `[[custom_models]]` to
keep it. A discovered embedding model (e.g. `nomic-embed-text`) is recorded too, and graph memory
uses it while `--auto-discover` is active. To use it permanently, set it in `[memory]`
(`embedding_provider = "openai-compat"`, `embedding_base_url`, `embedding_model`) or, in the
plain REPL, run `/memory provider openai-compat http://localhost:8092/v1 nomic-embed-text`.

### OAA gateways

```bash
wolfgang provider add oaa-gateway https://gateway.example \
  --agent-id my-agent --agent-key ~/.wolfgang/agent.key
```

This pins the gateway's instance key (receipts are then checked against it), stores the
gateway's API key, and adds every chat model the gateway lists. `--agent-id` and `--agent-key`
add the identity that signs each request's attestation (`jwt_sub`, `jwt_key_file`, and
`jwt_alg = "RS256"`; `--jwt-alg` changes the algorithm). `--keys-url URL` compares the pinned
key with the one the operator publishes. Details: [Working with an OAA gateway](gateway.md).

## Model backends

The `backend` field tells Wolfgang how to talk to an endpoint. Requests use the OpenAI chat
completions format: they go to `<endpoint>/chat/completions`, with `/v1` inserted when the
endpoint does not end in it (gateways: exactly `<endpoint>/chat/completions`).

| Backend | `backend =` | Needs | Tool calling |
|---|---|---|---|
| Hosted OpenAI-compatible API (OpenAI, Gemini, Groq, Mistral, OpenRouter, …) | `openai` (the default) | the provider's API key | yes |
| Anthropic | `anthropic` | an Anthropic API key | yes |
| Local or self-hosted server (Ollama, LM Studio, vLLM, llama.cpp, MLX) | `ollama` or `local` (may be omitted for an endpoint on this machine) | nothing | yes (MLX preset: off) |
| [OAA gateway](gateway.md) | `malgra` (the backend id for any OAA gateway) | the gateway's API key or an agent identity | yes |

```toml
# A hosted provider (OpenAI)
[[custom_models]]
name     = "gpt"
endpoint = "https://api.openai.com/v1"
backend  = "openai"
model_id = "<an OpenAI model id>"
api_key  = "${secret:OPENAI_API_KEY}"      # wolfgang secrets set OPENAI_API_KEY

# Anthropic
[[custom_models]]
name     = "claude"
endpoint = "https://api.anthropic.com"
backend  = "anthropic"
model_id = "<an Anthropic model id>"
api_key  = "${secret:ANTHROPIC_API_KEY}"   # wolfgang secrets set ANTHROPIC_API_KEY

# A local server
[[custom_models]]
name           = "local-coder"
endpoint       = "http://localhost:11434/v1"
backend        = "ollama"
model_id       = "qwen2.5-coder"
context_window = 32768
```

`${secret:NAME}` reads `NAME` from the environment, else from the encrypted store. Put a key in
the store with `wolfgang secrets set NAME`; `wolfgang secrets import` moves plain-text keys out of
an existing `config.toml`.

### `[[custom_models]]` fields

| Field | Meaning |
|---|---|
| `name` | What you call the model in Wolfgang (`/m`, `[roles]`, `-m`) |
| `endpoint` | Base URL of the API (e.g. `https://api.openai.com/v1`) |
| `backend` | `openai` (default) · `anthropic` · `ollama`/`local` · `malgra` (OAA gateway) |
| `model_id` | The provider's model id |
| `api_key` | The key, always as `${secret:NAME}` |
| `context_window` | The model's context window in tokens; sizes history compaction |
| `temperature`, `max_tokens` | Generation settings (defaults 0.7 and 8192) |
| `reasoning` | `true` for a reasoning model (OpenAI's o-series and GPT-5, gpt-oss): it gets `max_completion_tokens`, its default temperature and `reasoning_effort` from `/think effort`. The OpenAI and Groq presets set it |
| `reasoning_effort` | `low`, `medium` or `high` for this model, instead of `/think effort` |
| `tools` | `false` switches tool calling off for a model that cannot do it |
| `extra_headers` | Extra request headers, e.g. `{ X-Title = "Wolfgang" }` |
| `private` | `true` lets triage send private turns to this model; `false` never ([Guardian](guardian.md)) |
| `preset` | Written by `/provider add`, so `/provider rm` can find the entries |
| `secure`, `malgra_*`, `jwt_*`, `handshake_secret`, `accept_guard_hosted` | OAA gateway settings ([gateway.md](gateway.md)) |

Backends with their own sign-in (named connections, token exchange) come as provider plugins: a
Python module named in `[plugins] modules`. Ordinary hosted APIs need none.

## Model roles and orchestrator (`[roles]`, `/orchestrate`)

Roles send different work to different models: a large model for design, a fast or local one for
code, a cheap one for summaries. Off by default; nothing changes until you map a role.

```toml
[roles]                         # values are [[custom_models]] names
architect    = "claude"         # design and planning sub-agents
coder        = "local-coder"    # implementation sub-agents
reviewer     = "gpt"            # verification sub-agents
summarizer   = "small-fast"     # history compaction (a cheap model saves money)
orchestrator = "claude"         # top-level model in orchestrator mode
guard        = "local-coder"    # local guard model: PII pass, triage, prompt-guard confirmation
private      = "local-coder"    # serves turns triage marks private
```

- `/roles` lists the mapping; `/role set <name> <model>`, `/role unset <name>`;
  `/role run <name> <task…>` runs a one-shot sub-agent on that role's model.
- The agent can delegate by itself with its `subagent` tool, naming a role. A role changes
  **only the model**, never the tool set or the approval gates, and the result carries a
  `[subagent … · model=…]` header so you can see which model answered.
- `/orchestrate on` puts the top-level agent on the `orchestrator` model and steers it to split
  work into role-tagged sub-agents (architect → coder → reviewer).
- A role pointing at a gateway (`backend = "malgra"`) keeps the full attested path.
- Pinning one model switches roles off: with `MODEL=…` in the environment or `wolfgang -m …`,
  roles and orchestrator mode are inert for that run.
