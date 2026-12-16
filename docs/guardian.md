# Guardian: personal data, triage, prompt guard

## Guard persona — PII masking & read-only mode (`[guardian]`, `/guard`)

An optional local **guard** that sanitizes and polices the context before your coding
model sees it — ideal when the coder is a hosted model and the guard is a local one. Off
by default.

```toml
[guardian]
pii       = true                  # mask PII before it reaches the model
pii_llm   = true                  # + a guard-role LLM pass for names/addresses/orgs
readonly  = false                 # deny mutating tools (write/edit, mutating bash/SQL)
role      = "guard"               # [roles] name for the guard model (local recommended)

[roles]
guard = "local-coder"             # the guard model — never the default/hosted model
```

- **PII masking** rewrites emails, cards (Luhn-checked), IBANs, SSNs, phones, IPs, and
  API keys to stable placeholders (`jane@acme.com` → `[EMAIL_1]`) in tool results, your
  prompts, and recalled memory. Deterministic regex tier always runs; the optional LLM tier
  (names/addresses/orgs) runs **only when the guard model is on a private transport**
  (local or behind an [OAA](https://github.com/KellerKev/OAA) gateway) — otherwise it stays regex-only and never sends your data to a remote
  model. `/guard pii map` resolves placeholders locally; masking counts (never values) ride
  the gateway attestation.
- **Read-only mode** (`/guard readonly on`) denies `write`/`edit`, external tools and
  `lakesh_query` (unless listed in `readonly_allow_tools`, and then only single read
  statements that touch no file or URL) deterministically, and classifies grey-zone bash via the guard model — mutating **or
  uncertain → denied, before any approval prompt** (fail closed; bypass mode can't override
  it). Safe commands (`git status`, `ls`, `grep`) pass without a model call.
- Commands: `/guard status | pii on|off|map | readonly on|off | triage on|off | prompt …`. TUI shows a
  `🛡` badge (and `🔒 private` during a private session).

### Triage — let a local model decide where each turn goes

With `triage = true`, the guard model classifies every turn **before** any inference —
**privacy**, **security risk**, **intent**, and **complexity** — and Wolfgang picks the
model from that. A turn carrying customer data stays on your machine; a gnarly design task
goes to the frontier model; a quick question goes to the cheap one.

```toml
[guardian]
triage            = true
private_role      = "private"            # serves private turns — must be local or malgra
privacy_threshold = "confidential"       # internal | confidential | restricted
private_sticky    = "session"            # session (until /clear) | turn
complex_role      = "frontier"           # complexity=high turns
simple_role       = "fast"               # complexity=low turns
intent_roles      = { review = "reviewer", design = "architect" }
on_security       = "warn"               # high-risk turn: warn | local | readonly | block

[roles]
guard   = "local-coder"                  # the classifier (private transport required)
private = "local-coder"
```

- **Precedence:** privacy > security > orchestrator > intent > complexity > default.
- **Monotonic signals.** Deterministic checks (PII regex, content-guard injection score)
  always run and only *raise* a verdict — the classifier can't talk Wolfgang out of a
  detected API key. The classifier itself only runs on a guard model reachable over a
  **private transport**, so the raw prompt is never sent to a remote model to decide
  whether it's private.
- **Privacy is enforced, not suggested.** In a private session every inference — top-level
  turns, subagents, compaction — may only reach a private transport (`private_transports`,
  default local + OAA gateway). A call to a remote model is redirected to the `private` role,
  or **refused** if none is mapped (fail closed). Privacy is sticky for the session by
  default because the sensitive content stays in the history; `/clear` ends it.
- **What counts as private.** The endpoint decides, not the label:
  - a local model is private when its endpoint is this machine or an address on a private
    network (`localhost`, a loopback, private-range or link-local IP address). `backend =
    "ollama"` pointed at a remote host is not private;
  - a gateway (`backend = "malgra"`) is private as long as `malgra` is listed in
    `private_transports`, which it is by default: private turns go to it marked as private in the
    signed attestation. What the gateway then does is its operator's setting: it keeps such a turn
    on a model the operator or the customer controls, or refuses it, when it runs with
    `attestation_triage = true` and `attestation_private_fallback = "block"`, or hands it to the
    customer's own model when one is connected for private answers. Wolfgang does not take that
    on trust, and it does not find out by trying: before it sends a private turn it reads the
    gateway's signed statement of what it does with such turns (`GET /v1/governance`). A gateway
    that states it may forward them is not private, and the turn goes to your local private
    model or is refused here. So is a gateway whose statement does not verify (unsigned, signed
    with another key, altered, old) or cannot be fetched: a statement that fails verification
    never makes a gateway private. A gateway that would only refuse private turns (it keeps them
    nowhere) is not sent them either, so they never leave your machine. When the statement names
    a `floor` for your credential, every turn to that gateway counts as at least that private,
    in Wolfgang's own routing as well. A guard the operator runs for you (`guard_hosted`) reads
    turns unmasked and is not your own model: it counts only if you chose it, with
    `accept_guard_hosted = true` on the model. A gateway that states nothing (an older one) is
    judged by its answers: every answer says where the request went (the `route` in the signed
    receipt, bound to the request that was sent; the plain headers never excuse it), and a
    gateway that sent a private turn to a frontier model, or to a guard you did not choose, is not
    treated as private for the rest of the session, with a warning in the header. If the gateway is not run
    by or for your organisation, remove `malgra` from `private_transports`;
  - `private = true` or `private = false` on a `[[custom_models]]` entry states it for that one
    model and takes precedence: `true` for a server your organisation runs under a host name,
    `false` to exclude a single gateway or local server.
- **Security actions:** `warn` (status line), `local` (keep the turn private), `readonly`
  (read-only tools for that turn), or `block` (refuse the turn locally).
- **Signed markers for the gateway.** When a turn goes through an OAA gateway, the verdict rides every
  signed attestation as a `wolfgang.triage` check bound to the exact prompt
  (`prompt_sha256`). Its `verdict` is `allow` or `flag` (private or medium+ risk) — never
  `block` — and `score` carries the security risk, so the gateway's
  `attestation_guard_max_score` can act on it today. Structured `labels`
  (`privacy`, `security`, `intent`, `complexity`, `route`, `private`, `sticky`, `source`)
  are there for Malgra-side routing and policy.

### Prompt guard — a small local model flags injection before anything is sent

With `prompt_guard = true`, every user turn is scored by a small classifier on your CPU
(about 10–50 ms) **before any model sees it**: is this a prompt injection or a jailbreak?
No GPU, no remote call.

```toml
[guardian]
prompt_guard           = true
prompt_guard_model     = "fortress-xs"         # preset, or a local model directory
prompt_guard_threshold = 0.9
on_injection           = "flag"                # flag (the gateway decides) | block (refuse here)
prompt_guard_confirm   = false                 # put hits to your local guard model first
```

```
/guard prompt download        # fetch the model once (~94 MB), every file hash-checked
/guard prompt on
/guard prompt test <text>     # score any text
```

- **flag** (default): the turn goes ahead with a signed `wolfgang.prompt_guard` check in
  every gateway attestation: the model (`name@weights-hash`), its score and the decision. The check
  carries `labels.flag = "injection"`, by which a gateway knows a client injection flag (with
  verdict `flag`, OAA `specs/04` §8); the triage check never carries it.
  The gateway never treats it as a verdict: if your organisation's own guard (on your premises, via
  the tunnel) allows the request, the flag is cleared; without a guard, the gateway refuses a flagged
  request by default (`client_flag_action`), so flagged text never reaches a frontier model.
- **block**: a hit is refused on your machine and nothing is sent. The refusal goes into a
  local hash-chained log (`~/.wolfgang/guard/refusals.jsonl`), each entry signed with your
  gateway attestation key and holding the SHA-256 of the text, never the text, and is reported
  to the gateway's signed ledger (`/guard prompt log sync` retries when the gateway was unreachable).
  `/guard prompt log verify` checks the chain and every signature.
- **confirm**: a hit is first put to your guard model (local only) as a yes/no question, in
  either mode; "no" clears it. With a good local model this cuts false alarms from ~3% to ~0.2%,
  which matters because the gateway refuses flags no guard clears. No private guard model, or no
  clear answer, keeps the hit.
- A hit also raises triage's security level to high, so `on_security` applies as well.
- Until the model is downloaded (or if it fails to load), turns go ahead and the check says
  `unavailable`, never a clean scan; `/guard status` shows it.
- **Models** (`/guard prompt models`): pinned to one revision with the SHA-256 of every file.
  Measured on 739 prompts (510 harmless: coding requests, scary-sounding coding prompts, chat;
  229 attacks: direct and indirect injections, jailbreaks, English/German/Dutch/French),
  threshold 0.9:

  | Model | Licence | Download | False alarms | Caught | CPU |
  |---|---|---|---|---|---|
  | `fortress-xs` (default) | Apache-2.0 | ~94 MB | 3% | 72% | ~50 ms |
  | `protectai-v2` | Apache-2.0 | ~750 MB | 3% | 69% | ~180 ms |
  | `neuraltrust-small` | MIT | ~600 MB | 2% | 56% | ~75 ms |
  | *for comparison:* Qwen 3.6 35B-A3B asked yes/no (GPU) | | | 2% | 84% | ~0.4 s |
  | *classifier + that model confirming* | | | 0.2% | 69% | |

  No classifier is accurate enough to refuse on its own, which is why `flag` is the default.
  Any ONNX sequence classifier works too: point `prompt_guard_model` at a directory with
  `model.onnx`, `tokenizer.json` and a `config.json` naming the malicious label.
- **Tool output, memory and tool descriptions** (the indirect channel):
  `[content_guard] provider = "classifier"` scores them with the same model, in overlapping
  windows. Very long text is scored on its head and tail, and the check says so.
