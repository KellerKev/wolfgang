# Architecture

How one turn flows through Wolfgang, and where the code lives. Read this before changing Wolfgang or
writing a plugin.

Every turn follows the same loop:

1. Your input is checked and a model is chosen.
2. The model may ask for tools.
3. Each tool call passes the same gates before it runs.
4. Its result is checked before the model sees it.

Every Guardian control is off by default except the content guard's pattern scan. With no control
turned on, your input goes straight to the model you picked: a local or self-hosted model, a hosted
API, or an OAA gateway.

```mermaid
flowchart TB
    IN([Input: terminal UI or REPL]) --> G
    subgraph G [Guardian, each step only when turned on]
        direction LR
        PG[Prompt guard] --> TR[Triage] --> PII[Personal-data masking]
    end
    G --> R{Model routing}
    R -->|private turn| LOC[Local or self-hosted model]
    R -->|OpenAI- / Anthropic-compatible API| API[Hosted model]
    R -->|signed attestation, encrypted channel| GW[OAA gateway]
    LOC & API & GW --> LOOP
    subgraph LOOP [Tool loop: app.py and ui/tui.py]
        direction LR
        ASK[Model asks for a tool] --> GATE[Gates in core/executor.py: plan mode, hooks and read-only, approval]
        GATE --> RUN[Built-in tool · MCP · SMCP · plugin tool]
        RUN --> SCAN[app.run_tool: result scanned, masked, capped]
    end
    SCAN -->|next step| R
    LOOP --> OUT([Streamed answer])
```

Hosted APIs need no plugin. Any OpenAI- or Anthropic-compatible endpoint with an `api_key` goes
through the built-in OpenAI-compatible engine (`wolfgang/plugins/openai_compat/`). Provider presets
(`/provider add openai`, `anthropic`, `gemini`, `groq`, `mistral`, `openrouter`, …) only write the
configuration for you. An OAA gateway is a proxy that checks, masks and routes requests and signs a
record of each one; its backend id is `malgra` (see [Working with an OAA gateway](gateway.md)).

**Order of the gates for one tool call** (`wolfgang/core/executor.py`, called from `app.run_tool`):

1. A tool disabled by the sandbox profile is refused. (Just before, `app.run_tool` checks the
   arguments of MCP/SMCP tools with the content guard.)
2. Plan mode blocks `bash`, `write`, `edit`, `lakesh_query`, MCP/SMCP tools and plugin-marked tools.
3. Pre-tool hooks run: your `[[hooks.pre_tool]]` commands and Guardian's read-only check. They can
   deny or change a call, never approve it.
4. The approval gate uses a saved answer, or asks you. In auto mode the question goes to the
   auto-mode check first (`wolfgang/plugins/guardian/auto.py`): it allows the call, refuses it
   back to the model, or hands it to you.
5. The tool runs.
6. `app.run_tool` then passes the result through the content guard, personal-data masking and the
   size cap, in that order, before the model sees it.

## Module map

| Path | Responsibility |
|------|----------------|
| `wolfgang/cli.py` | The `wolfgang` command: flags and sub-commands (`provider`, `secrets`, `sandbox`, `guard`, `update`). |
| `wolfgang/app.py` | Configuration, model routing, the built-in tools and their registry, the approval gate, memory and skill wiring, the agent loop of the plain REPL. |
| `wolfgang/ui/tui.py` | Terminal UI: chat, its own copy of the agent loop, pickers, plan, question and approval dialogs, header (theme in `wolfgang/ui/styles/`). |
| `wolfgang/prompts/system.md` | The system prompt template (`~/.wolfgang/system_prompt.md` overrides it). |
| `wolfgang/core/registry.py` · `wolfgang/core/executor.py` | Tool registry; dispatch with the plan-mode, hook and permission gates. |
| `wolfgang/core/filetext.py` | Text of files for `read` (PDFs page by page, binary files recognised); also the `grep` worker process. |
| `wolfgang/core/permissions.py` | Saved approvals (`permissions.json`) and the rules for which grants are allowed. |
| `wolfgang/core/context.py` | Context-window budget, history compaction, output caps. |
| `wolfgang/core/plugin_host.py` | Plugin discovery and everything a plugin can register. |
| `wolfgang/core/hooks.py` | Shell hooks from `[[hooks.<event>]]`. |
| `wolfgang/core/secrets.py` | The encrypted secret store and `${secret:NAME}` references. |
| `wolfgang/core/mcp.py` · `wolfgang/core/skills.py` | MCP client (http, sse, stdio); skill manifest loading. |
| `wolfgang/core/sandbox_status.py` · `wolfgang/core/jcs.py` | Sandbox posture for attestations; RFC 8785 canonical JSON. |
| `wolfgang/engine/providers/` | Provider registry and selection; providers register through the plugin host. |
| `wolfgang/engine/tools/` | Tool schemas for each wire format, built from the registry. |
| `wolfgang/engine/memory.py` · `wolfgang/engine/skill_knowledge.py` · `wolfgang/engine/retry.py` | Flat memory files; skill knowledge indexing; retries of transient errors. |
| `wolfgang/plugins/openai_compat/` · `ollama/` · `anthropic/` | The OpenAI-compatible engine used for local, self-hosted and hosted models; transport classifiers for local and Anthropic endpoints. |
| `wolfgang/plugins/presets/` | `/provider` presets: hosted, EU-hosted, local runtimes, OAA gateways. |
| `wolfgang/plugins/malgra/` · `xaa/` | OAA gateway client: encrypted channel, attestations, receipts, the offline verifier; Cross-App Access tokens. |
| `wolfgang/plugins/smcp_native/` · `smcp_transport/` | Built-in [SMCP](https://github.com/KellerKev/smcp) client and transport. |
| `wolfgang/plugins/guardian/` | Personal-data masking, read-only mode, triage, prompt guard, auto mode's check. |
| `wolfgang/plugins/content_guard/` | Scanning of tool output, tool definitions and memory; the local classifier. |
| `wolfgang/plugins/zettel_memory/` · `code_rag/` | Graph memory (Zettelkasten memory); code search. |
| `wolfgang/plugins/lakesh/` | Read-only SQL over lakehouses and databases. |
| `wolfgang/plugins/ctx_tasks/` | Todos and tasks (`~/.wolfgang/tasks.json`). |
| `wolfgang/plugins/user_hooks/` · `secrets_mgr/` · `sandbox_info/` | `/hooks`, `/secrets`, `/sandbox` commands. |
| `wolfgang/sandbox/` | Podman sandbox launcher, profiles, egress proxy, vouchers ([Sandboxes](SANDBOX.md)). |
| `wolfgang/guard/` | The guard service: your own AI check for a gateway ([Guard service](guard.md)). |
| `wolfgang/update.py` | `wolfgang update` and the daily release check ([Updates](updates.md)). |
| `wolfgang/skills/` | Bundled skills. |

## An example turn

In the plain REPL, with `/verify on` and the project folder granted *Always* earlier (so no
approval question appears):

```text
local-coder ❯ refactor the retry logic in client.py to use exponential backoff

  ▶ read client.py
  ⎿ 84 lines, 2911 chars

  ▶ edit client.py
  ⎿ ok: replaced 1 occurrence(s)

Retries now back off exponentially (0.5 s → 8 s) with jitter.
  ✓ Verification passed (pixi run test)

                                                    5210→312 tokens · 9.4s
```

The terminal UI shows the same steps, with the approval dialogs in between.
