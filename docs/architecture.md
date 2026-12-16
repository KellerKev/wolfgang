# Architecture

One loop runs every turn: input is checked and routed, the model may call tools, and every tool
call passes the same gates before it runs.

```mermaid
flowchart TB
    IN([Input: TUI or CLI]) --> G
    subgraph G [Guardian]
        direction LR
        PG[Prompt guard] --> TR[Triage] --> PII[Personal-data masking]
    end
    G --> R{Model routing}
    R -->|private turn| LOC[Local model]
    R -->|OpenAI- / Anthropic-compatible| API[Hosted model]
    R -->|signed attestation, encrypted channel| GW[OAA gateway]
    LOC & API & GW --> LOOP
    subgraph LOOP [Tool loop: wolfgang/core/executor.py]
        direction LR
        ASK[Model asks for a tool] --> GATE[Plan mode, read-only, approval gates]
        GATE --> RUN[Registry · MCP · SMCP]
        RUN --> SCAN[Result scanned, masked, capped]
    end
    SCAN -->|next step| R
    LOOP --> OUT([Streamed answer])
```

**Module map**

| Path | Responsibility |
|------|----------------|
| `wolfgang/app.py` | Config, auth, model routing, tool registry, the agentic loop, CLI REPL. |
| `wolfgang/ui/tui.py` | Textual TUI — chat, pickers, plan/question/approval overlays, status header (theme in `wolfgang/ui/styles/`). |
| `wolfgang/engine/providers/` | Provider abstraction routing local/OpenAI/Anthropic/Malgra; additional providers register via the plugin host. |
| `wolfgang/engine/tools/` | Tool-schema builders (OpenAI function format) + registry init. |
| `wolfgang/core/registry.py` · `wolfgang/core/executor.py` | Tool registry and the dispatch/permission/plan-mode executor. |
| `wolfgang/core/permissions.py` · `wolfgang/core/context.py` | Permission store; context-window budgeting + history compaction. |
| `wolfgang/core/mcp.py` · `wolfgang/core/skills.py` | MCP client (http/sse/stdio); skill manifest loading. |
| `wolfgang/plugins/malgra/` · `wolfgang/plugins/smcp_native/` · `wolfgang/plugins/smcp_transport/` · `wolfgang/plugins/xaa/` | [OAA](https://github.com/KellerKev/OAA) gateway channel, attestations and receipts, native [SMCP](https://github.com/KellerKev/smcp) client/transport, Cross-App-Access tokens. |
| `wolfgang/plugins/openai_compat/` · `wolfgang/plugins/ollama/` · `wolfgang/plugins/anthropic/` | OpenAI-compatible engine + thin transport plugins. Hosted providers are droppable plugins. |
| `wolfgang/plugins/zettel_memory/` · `wolfgang/engine/memory.py` · `wolfgang/plugins/code_rag/` | Graph memory + flat-memory I/O; codebase RAG (semantic code search). |
| `wolfgang/plugins/ctx_tasks/` · `wolfgang/engine/skill_knowledge.py` | Task/todo management; skill knowledge indexing. |

## An example turn

```text
❯ refactor the retry logic in client.py to use exponential backoff

● I'll read the file first, then apply the change.

▶ read(client.py)
  ⎿ [file contents…]

▶ edit(client.py, …)
  ⎿ updated client.py

⚠ Verification (pixi run test) — passed

● Done — retries now back off exponentially (0.5s → 8s) with jitter.
```
