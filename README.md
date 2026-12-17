<p align="center">
  <h1 align="center">Wolfgang</h1>
  <p align="center">
    <b>A security- and privacy-first agent harness</b>
    <br />
    <em>Controls applied before any request leaves the machine, and signed evidence of what was applied.</em>
  </p>
</p>

<p align="center">
  <img src="assets/wolfgang-tui.png" alt="Wolfgang in the terminal" width="100%" />
</p>

## Why Wolfgang

AI coding agents read source code, customer data and credentials, and send parts of it to a
model. Whether that model is hosted by a provider, run on the organisation's own servers or on a
laptop, nobody can usually show afterwards which controls were applied before the data went out.

Organisations that handle confidential data are left with an unsatisfactory choice: keep AI
agents out, or adopt them without verifiable controls. Neither holds up in a regulated
environment or a customer's security review.

Wolfgang is a terminal coding agent built for that environment. It works with any model: hosted
APIs (OpenAI, Anthropic, Google Gemini, Mistral, Groq, OpenRouter, Hugging Face, Scaleway, Nebius
or any OpenAI-compatible API), self-hosted and local models, and OAA gateways. The controls you
turn on decide what goes where:

- Personal data can be masked before any model sees it.
- With triage on, a turn classified as confidential stays on a model you control; every other turn
  goes to whichever model you chose.
- With an attestation key configured, each request to a gateway carries signed evidence of the
  controls applied, which a gateway, an auditor or a customer can check independently.

Used with a hosted provider, the same controls (masking, prompt guard, approvals) run on your
machine before each request is sent. Used with a local model, Wolfgang sends nothing off the
machine without your approval.

## Quick start

Requires Python 3.12 or later on Linux or macOS. Install with [uv](https://docs.astral.sh/uv/)
(it fetches a suitable Python for you) or pipx:

```bash
uv tool install wolfgang-agent      # or: pipx install wolfgang-agent
wolfgang --help                     # the options and subcommands
```

The package is called `wolfgang-agent`; the command is `wolfgang`.

**Or in one step.** The setup script installs Wolfgang when it is missing and adds a provider's
recommended models, with the key in the encrypted store:

```bash
curl -fsSLO https://raw.githubusercontent.com/KellerKev/wolfgang/main/scripts/setup.sh
sh setup.sh ollama            # local Ollama on this machine
sh setup.sh ollama-cloud      # Ollama's hosted models (asks for your Ollama key)
sh setup.sh openai            # asks for your OpenAI key; adds the newest GPT model
sh setup.sh anthropic         # asks for your Anthropic key; adds Claude Sonnet, Opus and Haiku
sh setup.sh gemini            # asks for your Google AI Studio key; adds the newest Gemini model
sh setup.sh groq              # asks for your Groq key; adds gpt-oss-120b
sh setup.sh mistral           # asks for your Mistral key; adds Mistral Large (EU-hosted)
sh setup.sh openrouter        # asks for your OpenRouter key; adds DeepSeek, GLM, Kimi and Qwen
```

Any other preset works the same way.

### Pick your models

Three equally supported ways; you can mix them, and switch any time with `/m` inside Wolfgang.

**A hosted provider.** One command adds the provider's chat models. It uses the API key from
the environment variable shown below when that is set; otherwise it asks for the key and keeps it
in Wolfgang's encrypted secret store, never in plain text in the configuration:

```bash
wolfgang provider add openai          # OPENAI_API_KEY
wolfgang provider add anthropic       # ANTHROPIC_API_KEY
wolfgang provider add gemini          # GEMINI_API_KEY
wolfgang provider add mistral         # MISTRAL_API_KEY (also: groq, openrouter, huggingface, scaleway, nebius)
wolfgang provider add ollama-cloud --recommended   # OLLAMA_API_KEY: Ollama's most popular hosted models
wolfgang provider add openai <model>  # name a model id to choose it
```

`wolfgang provider list` shows every preset. Any other OpenAI-compatible API is one
`[[custom_models]]` entry ([getting started](docs/getting-started.md)).

**A local runtime.** Start Ollama, LM Studio, vLLM, llama.cpp or MLX. With Ollama running and
nothing configured yet, Wolfgang finds it on first start and asks which model to use (`/setup`
repeats this). The others: `wolfgang provider add lmstudio` (or `vllm`, `llamacpp`, `mlx`).

**An OAA gateway.** A gateway is a server between Wolfgang and the models that checks, masks,
routes and records every request. Run your own or use an operator's:

```bash
wolfgang provider add oaa-gateway https://gateway.example
```

See [Working with an OAA gateway](docs/gateway.md).

### Your first task

```bash
cd ~/code/my-project
wolfgang                            # the terminal UI; `wolfgang --no-tui` for the plain REPL
```

Pick a model with `/m` (or Ctrl+T), then type a task in plain words, for example
`explain how this project is structured`. Before any file is written or command run, Wolfgang
shows what it will do and asks. `/help` lists the commands.

### Optional controls

Type these inside Wolfgang. Each is off until you turn it on:

```text
/guard pii on           # mask personal data before it reaches a model
/guard prompt download  # once: the local injection classifier (~94 MB, hash-checked)
/guard prompt on        # score each turn for prompt injection
/guard triage on        # classify each turn; keep private ones on a private model
```

Set a private model before turning triage on: `/role set private <model>`, where the model is
local, marked `private = true`, or behind a gateway that keeps private turns. Without one, a turn
triage marks private is refused rather than sent to a hosted model.

A local guard model (`/role set guard <model>`) makes two of these better: triage then classifies
each turn with that model instead of patterns alone, and the prompt guard can have its hits
confirmed. By default the prompt guard flags a suspicious turn for the gateway to judge;
`/guard prompt action block` refuses it on the machine instead. See [Guardian](docs/guardian.md).

## What you can do

| Area | What it is good for | How to start |
|---|---|---|
| **Models and roles** | Use any hosted, self-hosted or local model; send planning, coding, review and summaries to different models | `wolfgang provider add …` · `/m` · `/role set coder <model>` · `/orchestrate on` |
| **Coding harness** | Read, search and edit files, run commands and tests, plan before editing, keep a todo list, search the web after asking | type a task · `/plan` · `/verify on` · `/todos` |
| **Safety and approvals** | See a diff or the exact command before anything changes; undo; credential files are refused | on by default · `/undo` · `/guard readonly on` |
| **Modes** | Approve asks first; auto lets a check approve safe calls and refuse risky ones; plan explores read-only and proposes | Shift+Tab · `/mode` · `--auto` |
| **Privacy controls** | Mask personal data, keep confidential turns on private models, catch prompt injection | `/guard pii on` · `/guard triage on` · `/guard prompt on` |
| **Memory** | Project instructions and notes that carry over between sessions; optional linked graph memory | `/init` · `/memory add <note>` · `/memory search <query>` |
| **Code search** | Find code by meaning instead of reading whole files (needs the graph memory) | `/index` |
| **Data** | Read-only SQL over lakehouses and databases (Iceberg, DuckLake, DuckDB, files) with lakesh | install lakesh; the agent gets `lakesh_query` |
| **Skills** | Reusable instructions the agent loads when a task matches | `/skill list` · `/skill run <name> <task>` |
| **MCP and SMCP tools** | Connect tool servers; SMCP adds authentication and encryption to MCP | `~/.wolfgang/extensions/mcp.json` · `/smcp add …` |
| **Images** | Show the model a screenshot or diagram | `/image <path>` · `/paste` (Ctrl+V) |
| **PDFs** | Ask about a report, a paper or a manual | name the file; the model reads its text page by page |
| **Sandboxes** (preview) | Run the agent in a podman container with an egress allowlist | `wolfgang sandbox init` · `wolfgang sandbox run` |
| **Gateway evidence** | Signed attestations on each request, receipts kept and checked, ledger audits | `wolfgang provider add oaa-gateway <URL>` · `/receipts` |
| **Guard service** | Your own AI check on your own model, signing its verdicts for a gateway | `wolfgang guard init` |
| **Updates** | Install new releases only when Wolfgang's own build workflow produced them | `wolfgang update` |

Every command, flag and setting is listed in the [reference](docs/reference.md).

## How it works

```mermaid
flowchart LR
    You([User]) --> Checks
    subgraph Machine [User's machine]
        Checks[Controls you turn on<br/>personal data · triage · injection]
        Sign[Signed attestation<br/>OAA spec 04]
        Checks --> Sign
    end
    Checks -->|confidential turn| Local[Local model]
    Sign -->|encrypted channel| Gateway[OAA gateway]
    Gateway -->|masked and routed| Model[Any model]
    Gateway --> Ledger[(Signed ledger<br/>verifiable offline)]
    Machine -->|SMCP, signed| Tools[Tools · memory · other agents]
```

Approvals before edits and commands are on from the start. The privacy controls are off until
you turn them on, and a model can be reached directly or through a gateway.

1. **Control.** Once turned on, personal data is masked, each turn is classified for privacy and
   risk, and a local classifier scores it for prompt injection.
2. **Route.** With triage on, a confidential turn is sent only to a model you control; other turns
   go to the model you chose, hosted or not, directly or through a gateway.
3. **Attest.** With an attestation key configured, each request to a gateway carries a signed
   attestation of the controls applied, bound to the request body (its RFC 8785 canonical JSON).
4. **Contain.** Tools, memory and other agents are reached over an encrypted, signed channel, and
   the agent can run in a sandbox (preview) whose limits are vouched for by a signed launcher.

## Wolfgang and OAA

[Open Agent Attestation (OAA)](https://github.com/KellerKev/OAA) is an open
standard for verifiable AI governance. It defines what an agent and a gateway must sign so that any
third party can establish what happened. Wolfgang is its **reference agent**: the open
implementation of the agent side, against which other implementations are tested.

| Wolfgang | OAA | What it establishes |
|---|---|---|
| Signs each request to a gateway with the controls applied, once an attestation key is configured (without one, requests go unsigned and a warning is logged) | 04 | The agent attested its controls on exactly this request. With a registered RS256 key anyone can check it; with a shared secret, only the gateway can |
| Flags or refuses prompt injection, and reports refusals | 04 §8, §9 | Refusals are in the gateway's signed ledger; the text never left |
| Runs in a vouched sandbox and proves each request came from it (preview) | 05 | A registered launcher started this sandbox, from this image, with this egress allowlist; the request was signed with a key that exists only inside it and, for the moment it takes to hand it over, on the launcher's host |
| Keeps the gateway's receipts and audits its ledger against them with OAA's reference verifier | 01, 03, 12 | The gateway's record was not rewritten or cut short after a receipt was issued, and anything it deleted under its retention period was recorded; a tenant's own export is complete |
| Pins the gateway's key, on first use or from configuration | 06, 07 | The agent communicates with the same gateway every time |
| Reaches tools, memory and agents over [SMCP](https://github.com/KellerKev/smcp) | 08 | Every call is authenticated and encrypted; delegated permissions only narrow |
| Runs the organisation's own AI check | 11 | The organisation's own model decided, signed with its key |

An attestation is the agent's signed statement: it shows what the agent declared, and it is as
trustworthy as the machine the agent runs on. A sandbox and a gateway that checks requests
independently are what make it more than a declaration. [SECURITY.md](SECURITY.md) lists the
assumptions. Any implementation of OAA can serve as the gateway.

**Terms used here**

| Term | Meaning |
|---|---|
| Gateway | A server between agents and models that checks, masks, routes and records requests |
| Attestation | The agent's signed statement of which controls ran on one request |
| Receipt | The gateway's signed acknowledgement of one request, pinning its ledger at that moment; the agent keeps it |
| Ledger | The gateway's hash-chained, signed record of what it did, checkable offline |
| Triage | Classifying each turn (privacy, risk, intent, complexity) to decide where it may go |
| MCP / SMCP | The Model Context Protocol for tool servers; SMCP is its authenticated, encrypted variant |
| Sandbox, voucher | A podman container for the agent; the launcher's signed statement of how it was started |

## Documentation

| Read | For |
|---|---|
| [Getting started and models](docs/getting-started.md) | installing, hosted providers, local models, gateways, model roles |
| [Guardian](docs/guardian.md) | personal-data masking, read-only mode, triage, the prompt guard |
| [Working with an OAA gateway](docs/gateway.md) | encrypted channel, attestations, masking and routing, SMCP |
| [The agent harness](docs/harness.md) | modes (approve, auto, plan), verification, skills, MCP/SMCP tools, memory, lakesh, images, PDFs |
| [Sandboxes (preview)](docs/SANDBOX.md) | podman profiles, egress allowlists, launcher vouchers, hooks, secrets |
| [Guard service](docs/guard.md) | your own AI check on your own model, for a gateway |
| [Reference](docs/reference.md) | every command, flag, setting, environment variable and file |
| [Updates](docs/updates.md) | the update notice and verified installs |
| [Architecture](docs/architecture.md) | how one turn flows, and where the code lives |
| [Security](SECURITY.md) | the threat model and how to report a weakness |

## Projects that work together

Five open projects, one job each: proof, a safe channel, the agent, memory, training. Each works on its own.

```mermaid
flowchart LR
    W["Wolfgang<br/>agent"] -- implements --> O["OAA<br/>proof formats"]
    W -- "tools over" --> S["SMCP<br/>secure channel"]
    W -- "remembers with" --> Z["Zettelkasten memory<br/>agent memory"]
    Z -- "served over" --> S
    R["Rixi<br/>AI and ML training"] -- "agents over" --> S
    O -- "spec 08 profiles" --> S
```

| Project | What it does | How it fits |
|---|---|---|
| [OAA](https://github.com/KellerKev/OAA) | Open specifications, test vectors and an offline verifier: evidence of what agents and gateways did | The formats the others implement; its spec 08 profiles SMCP |
| [SMCP](https://github.com/KellerKev/smcp) | Authenticated, encrypted tool calls between agents, tools and other agents | The channel Wolfgang, Zettelkasten memory and Rixi speak |
| **Wolfgang** (this repository) | A security- and privacy-first agent harness | OAA's reference agent; remembers with Zettelkasten memory |
| [Zettelkasten memory](https://github.com/KellerKev/zettelkasten-memory) | Private, linked long-term memory for agents | Wolfgang's graph memory; one memory server for many agents over SMCP |
| [Rixi](https://github.com/KellerKev/rixi) | An open platform for AI and ML training | Its agents work together over SMCP 4.0 |

## Contributing

```bash
pixi run test           # the full offline suite: no model calls, no network
```

Continuous integration runs the tests, a linter and a dependency vulnerability scan on every push
to `main` and on every pull request. See [CONTRIBUTING.md](CONTRIBUTING.md) and
[CHANGELOG.md](CHANGELOG.md).

## License

MIT © [Kevin Keller](https://kevinkeller.org). See [LICENSE](LICENSE).
Contact: [kevinkeller.org/contact](https://kevinkeller.org/contact/).

Two parts are copies from [Open Agent Attestation](https://github.com/KellerKev/OAA) under their own
licences: the offline verifier `wolfgang/plugins/malgra/oaa_verify.py` (Apache License 2.0,
[LICENSES/Apache-2.0.txt](LICENSES/Apache-2.0.txt)) and the test vectors in `tests/data/oaa/`
(CC0 1.0, [tests/data/oaa/LICENSE](tests/data/oaa/LICENSE)).
