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

AI agents increasingly operate on source code, customer data and credentials. Most send this
material to model endpoints that cannot be audited, and none can demonstrate which controls were
applied before it left the organisation.

Organisations that handle confidential data are left with an unsatisfactory choice: exclude AI
agents, or adopt them without verifiable controls. Neither holds up in a regulated environment or a
customer's security review.

Wolfgang is built for that environment. It applies controls on the user's machine before any
request leaves it, restricts confidential work to models the organisation controls, and produces
signed evidence of the controls applied, which a gateway, an auditor or a customer can verify
independently.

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

1. **Control.** Once turned on (each control is opt-in), personal data is masked, each turn is
   classified for privacy and risk, and a local classifier scores it for prompt injection.
2. **Route.** A confidential turn is sent only to a model the organisation controls; other turns may
   use a hosted model or pass through a gateway.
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
assumptions.

Used on its own with a local model, Wolfgang sends nothing off the machine without the user's
approval: web search, external tools and lakehouse queries ask first, and a private session refuses
web search and lakehouses that are not on the machine or a private network. Used behind an OAA
gateway, every control it applies becomes verifiable evidence. Any implementation of OAA can serve
as that gateway.

## What you get

| | |
|---|---|
| **Security and privacy** | personal-data masking · turn triage and private routing · prompt guard · read-only mode · podman sandboxes (preview) · encrypted secrets store |
| **Agent harness** | plan mode · self-verification with your tests · sub-agents and model roles · skills · MCP and SMCP tools · approvals with diffs and undo |
| **Memory** | Zettelkasten graph memory that links and recalls, kept locally; a remote memory server is reached as SMCP tools |
| **Data** | SQL over lakehouses and databases with lakesh (Iceberg, DuckLake, DuckDB, files) |
| **Models** | local (Ollama, LM Studio, llama.cpp, vLLM) · any OpenAI-compatible API, including Anthropic's · provider presets · OAA gateways |

## Quick start

Requires Python 3.12 or later. With [uv](https://docs.astral.sh/uv/) (or pipx):

```bash
uv tool install wolfgang-agent      # or: pipx install wolfgang-agent
wolfgang                            # the terminal UI; `wolfgang --no-tui` for the plain REPL
```

`wolfgang update` installs a new release once PyPI's signed provenance shows that Wolfgang's own
publish workflow built it ([updates](docs/updates.md)). To work on Wolfgang itself, see
[CONTRIBUTING.md](CONTRIBUTING.md).

With [Ollama](https://ollama.com) running, Wolfgang detects it on first start and configures it.
The controls are then enabled with:

```text
/guard pii on           # mask personal data before it reaches a model
/guard triage on        # route private turns to private models
/guard prompt download  # once: the local injection classifier (~94 MB, hash-checked)
/guard prompt on        # score each turn for prompt injection
```

Two of these do more with a local guard model (`/role set guard <model>`): triage then classifies
each turn with that model, where it otherwise relies on patterns alone, and the prompt guard can
have its hits confirmed before acting on them. By default the prompt guard flags a suspicious
turn for the gateway to judge; `/guard prompt action block` refuses it on the machine instead.

## Documentation

| Read | For |
|---|---|
| [Getting started and models](docs/getting-started.md) | local models, auto-discovery, providers, model roles |
| [Guardian](docs/guardian.md) | personal-data masking, read-only mode, triage, the prompt guard |
| [Working with an OAA gateway](docs/gateway.md) | encrypted channel, attestations, masking and routing, SMCP |
| [The agent harness](docs/harness.md) | plan mode, verification, skills, MCP/SMCP tools, memory, lakesh, images |
| [Sandboxes (preview)](docs/SANDBOX.md) | podman profiles, egress allowlists, launcher vouchers |
| [Guard service](docs/guard.md) | your own AI check on your own model, for a gateway |
| [Commands and configuration](docs/reference.md) | every slash command and setting |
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

Continuous integration runs the tests, a linter and a dependency vulnerability scan on every push.
See
[CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).

## License

MIT © [Kevin Keller](https://kevinkeller.org). See [LICENSE](LICENSE).

Two parts are copies from [Open Agent Attestation](https://github.com/KellerKev/OAA) under their own
licences: the offline verifier `wolfgang/plugins/malgra/oaa_verify.py` (Apache License 2.0,
[LICENSES/Apache-2.0.txt](LICENSES/Apache-2.0.txt)) and the test vectors in `tests/data/oaa/`
(CC0 1.0, [tests/data/oaa/LICENSE](tests/data/oaa/LICENSE)).
