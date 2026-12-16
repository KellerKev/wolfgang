# Guardian: personal data, triage, prompt guard, content guard

Guardian decides what each turn may reveal and where it may go, before anything leaves your
machine. It lets you use any model with confidence: a hosted frontier model for everyday work, a
local or self-hosted model for what must stay inside, and an [OAA](https://github.com/KellerKev/OAA)
gateway when you need evidence.

Using a hosted model (OpenAI, Anthropic, Google Gemini, Mistral, …) as your coding model is a
normal setup. The controls below decide which text it sees.

| Control | What it is good for | Default |
|---|---|---|
| [Personal-data masking](#personal-data-masking) | E-mail addresses, card numbers, keys and similar values never reach the model | off |
| [Read-only mode](#read-only-mode) | Let the agent investigate without changing anything | off |
| [Triage](#triage) | Classify each turn and send private ones only to private models | off |
| [Prompt guard](#prompt-guard) | Catch prompt injection and jailbreaks in what you send | off |
| [Content guard](#content-guard-tool-output-tool-definitions-and-recalled-memory) | Catch injected instructions in tool output, tool definitions and memory | on (patterns) |

## Words used on this page

- **Guard model.** The model your `guard` role points to (`/role set guard <model>`). It does
  Guardian's model-based checks. Some checks read your raw text, so they use the guard model only
  when it is a *private model*.
- **Private model.** A model that may see private content. Typical cases:
  - a local or private-network model
  - a model you mark `private = true`
  - a trusted OAA gateway

  The rules are [below](#what-counts-as-private).
- **Private session.** Once triage finds a turn private, every request in the session, including
  sub-agents and history summaries, goes only to private models. `/clear` or Ctrl+L ends it.
- **OAA gateway.** A proxy in front of models that checks, masks and routes requests and keeps a
  signed record of what it did. Its backend id in `config.toml` is `malgra`. See [Working with an
  OAA gateway](gateway.md).
- **Attestation.** The signed statement Wolfgang attaches to each request to a gateway, listing the
  checks applied to that exact request.
- **Grey-zone command.** A shell command that read-only mode cannot classify by its rules.

## Quick start

```text
/role set guard local-coder   # a local model for the model-based checks (optional)
/guard pii on                 # mask personal data
/guard triage on              # route private turns to private models
/guard prompt download        # once: the local injection classifier (~94 MB, hash-checked)
/guard prompt on
/guard status                 # what is on, and what each control is using
```

---

## Personal-data masking

Values such as `jane@acme.com` are replaced with stable placeholders (`[EMAIL_1]`) before the model
sees them. The real values stay in Wolfgang's memory for this session only.

```toml
[guardian]
pii       = true
pii_llm   = true          # also ask the guard model for names, addresses and organisations
pii_scope = ["tool_result", "user", "memory"]   # what is masked (default: all three)

[roles]
guard = "local-coder"     # needed for pii_llm; used only if it is a private model
```

- **Always masked (patterns):**
  - e-mail addresses
  - card numbers (Luhn-checked)
  - IBANs (checksum-checked)
  - US social-security numbers
  - phone numbers
  - IP addresses (not loopback)
  - API keys and tokens (`sk-…`, `ghp_…`, `AKIA…`, `AIza…`, JWTs, …)
- **Masked with the guard model:** names, addresses and organisations, when `pii_llm` is on.
  Your text goes to the guard model only if it is a private model; otherwise masking stays
  pattern-only and nothing extra is sent anywhere.
- **Where masking applies:**
  - your prompts (`user`)
  - tool results, including test output from self-verification (`tool_result`)
  - recalled and always-loaded memory (`memory`)
- `/guard pii map` shows which placeholder stands for which value, in your terminal only. When the
  request goes through a gateway, the masking counts (never the values) go into the attestation.

> **Placeholders are not turned back.** The model works with `[EMAIL_1]`, not the real address. If
> it writes or edits a file around a masked value, it writes the placeholder, or its edit does not
> match the file. Masking suits reading and reasoning over sensitive data. To change files that
> contain such values, turn masking off for that task or make the change yourself.

The prompt history files in `~/.wolfgang/` keep what you typed, unmasked; they never leave your
machine.

---

## Read-only mode

Let the agent look at a production checkout, a customer's repository or a live database without
being able to change anything.

`/guard readonly on` (`[guardian] readonly = true`) denies, before any approval prompt:

- `write`, `edit`, `memory_write`, `forget`, `memory_prune`, `memory_consolidate`
- every MCP and SMCP tool, and `lakesh_query`, unless listed in `readonly_allow_tools`. A listed
  `lakesh_query` may run only single read statements that touch no file or URL.
- any tool not known to be read-only, such as one added by a plugin, unless listed in
  `readonly_allow_tools`

Shell commands are sorted in three ways:

- **Known safe:** `ls`, `cat`, `grep`, `git status`, `git log`, `git diff` and similar run without a
  model call.
- **Known to change things:** `rm`, `mv`, `chmod` and similar are denied without a model call.
- **Grey zone:** everything else goes to the guard model as a yes-or-no question: does this command
  change anything? A changing or unclear answer, or no guard model at all, means denied (fail
  closed). Bypass cannot override this.
  - The guard model receives the command text whether or not it is a private model, so point
    `guard` at a model you are content to show your commands to.
  - `bash_llm = false` denies all grey-zone commands without asking.

Triage can also make a single high-risk turn read-only (`on_security = "readonly"`).

---

## Triage

Triage is a quick classification of each turn, made before any model is called. It looks at four
things:

- **privacy:** public, internal, confidential, restricted
- **security risk:** none, low, medium, high
- **intent:** for example review or design
- **complexity:** low, medium, high

Wolfgang then picks the model. A turn carrying customer data stays on a model you control; a hard
design task goes to the frontier model; a quick question goes to a cheap one.

```toml
[guardian]
triage            = true
private_role      = "private"            # serves private turns; must be a private model
privacy_threshold = "confidential"       # internal | confidential | restricted
private_sticky    = "session"            # session (until /clear) | turn
complex_role      = "frontier"           # complexity = high
simple_role       = "fast"               # complexity = low
intent_roles      = { review = "reviewer", design = "architect" }
on_security       = "warn"               # high-risk turn: warn | local | readonly | block

[roles]
guard    = "local-coder"                 # the classifier (used only if private)
private  = "local-coder"
frontier = "claude-large"                # any configured model, hosted or local
fast     = "small-hosted"
```

- **Two kinds of signal.**
  - *Patterns* always run, and they can only raise the verdict. An e-mail address or phone number
    makes a turn at least *confidential*; a key, card number, IBAN or social-security number makes
    it *restricted*.
  - *The guard model* adds intent, complexity and its own judgement, but only when it is a private
    model. Your raw prompt is never sent to a remote model to decide whether it is private.
    Without a private guard model, triage uses patterns alone (`triage_llm = false` forces that).
- **Order of precedence:** privacy, then security, then orchestrator, then intent, then
  complexity, then your default model.
- **Intents** for `intent_roles`: `question`, `explain`, `design`, `generate`, `edit`, `refactor`,
  `debug`, `review`, `test`, `research`, `ops`, `other`.
- **Security actions** for a high-risk turn:

  | `on_security` | Effect |
  |---|---|
  | `warn` | a warning in the status line |
  | `local` | keep that turn on a private model |
  | `readonly` | read-only tools for that turn |
  | `block` | refuse the turn here |

- After each turn a status line shows the verdict and the chosen model, for example
  `triage: privacy=confidential security=none → private:private (local-coder)`.

### Privacy is enforced, not suggested

In a private session, every request may only reach a private model: top-level turns, sub-agents,
history summaries. A request for another model is redirected to the `private` role, or **refused**
if none is mapped (fail closed).

- With `private_sticky = "session"` (default), privacy lasts until `/clear`, because the sensitive
  text stays in the history.
- With `"turn"`, only the private turn itself is held back.
- In a private session, web search is off. Lakehouse profiles that reach beyond this machine or
  your private network are refused.

### What counts as private

The endpoint decides, not the label.

| Model | Private? |
|---|---|
| `private = true` on its `[[custom_models]]` entry | Yes. This setting overrides every row below. |
| `private = false` on its entry | No |
| `backend = "ollama"` (or any backend on `localhost` / `127.0.0.1`) whose endpoint is this machine or a private-network IP address (private range, link-local) | Yes |
| The same backend pointed at a public host, or at a host *name* (other than `localhost`, `host.docker.internal`, `host.containers.internal`) | No. Use `private = true` for a server your organisation runs under its own name. |
| A hosted API (`backend = "openai"` or `"anthropic"` on a public endpoint) | No |
| Another backend (`openai`, …) on a private-network IP address | No: set `backend = "ollama"` (it speaks the same protocol) or `private = true` |
| An OAA gateway (`backend = "malgra"`) whose signed statement says it keeps private turns on a model you or your organisation control | Yes, while `malgra` is in `private_transports` (the default) |
| A gateway that states it may forward private turns, only refuses them, cannot be verified, or sent a private turn to a frontier model earlier in this session | No |

**Gateways in more detail.**

- **Checked before sending.** Before Wolfgang sends a private turn to a gateway, it reads the
  gateway's signed statement of what it does with such turns (`GET /v1/governance`). A statement
  that is unsigned, signed with another key, altered, old, or cannot be fetched never makes a
  gateway private. A gateway that would only refuse private turns is not sent them either, so they
  stay on your machine.
- **Floor.** When the statement names a `floor` for your credential, every turn to that gateway
  counts as at least that private, in Wolfgang's own routing too.
- **A guard the operator runs for you** (`guard_hosted`) reads turns unmasked. It counts only if
  you accept it with `accept_guard_hosted = true` on the model.
- **Older gateways that state nothing** are judged by their answers. The signed receipt for each
  request says where it went (its `route`). A gateway that sent a private turn to a frontier model,
  or to a guard you did not choose, stops counting as private for the rest of the session, and the
  header warns.
- **If the gateway is not run by or for your organisation,** remove `malgra` from
  `private_transports`.

The operator's side of this is described in [Working with an OAA gateway](gateway.md).

### Signed markers for a gateway

When a turn goes through an OAA gateway, the triage verdict travels in every signed attestation as
a `wolfgang.triage` check, bound to the exact prompt (`prompt_sha256`).

- Its `verdict` is `allow` or `flag`: `flag` means private, or medium risk and above. It is never
  `block`.
- `score` carries the security risk, so the gateway's `attestation_guard_max_score` can act on it.
- Structured `labels` (`privacy`, `security`, `intent`, `complexity`, `route`, `private`, `sticky`,
  `source`) are there for the gateway's routing and policy.

---

## Prompt guard

A prompt injection is text that tries to make the model ignore its instructions; a jailbreak tries
to talk it out of its safeguards. The prompt guard scores every turn you send with a small
classifier on your CPU, before any model sees it. The default model takes about 50 ms, with no GPU
and no remote call.

```toml
[guardian]
prompt_guard           = true
prompt_guard_model     = "fortress-xs"     # preset, or a local model directory
prompt_guard_threshold = 0.9
on_injection           = "flag"            # flag | block
prompt_guard_confirm   = false             # ask your private guard model before acting on a hit
```

**On its own (no gateway):**

- `flag` (default): the turn goes ahead, and a status line shows the score. With triage on, the hit
  counts as high security risk, so `on_security` applies.
- `block`: the turn is refused on your machine and nothing is sent. The refusal is written to
  `~/.wolfgang/guard/refusals.jsonl`.
  - Each entry holds the SHA-256 of the text, never the text, and is chained to the previous entry
    by hash.
  - `/guard prompt log verify` checks the chain.

**With an OAA gateway:**

- `flag`: every attestation carries a signed `wolfgang.prompt_guard` check: the model
  (`name@weights-hash`), the score and the decision, with `labels.flag = "injection"`. The gateway
  treats this as a flag, not a verdict:
  - If your organisation's own guard allows the request, the flag is cleared.
  - Without such a guard, the gateway by default holds the flagged request back
    (`client_flag_action`). See [Guard service](guard.md).
- `block`: refusal entries are also signed with your gateway attestation key and reported to the
  gateway's signed ledger. `/guard prompt log sync` retries when the gateway was unreachable.

**Confirmation.** With `prompt_guard_confirm = true`, a hit is first put to your guard model as a
yes-or-no question, in either mode. Only a private guard model is asked, and "no" clears the hit.

- With a good local model this cuts false alarms from about 3% to about 0.2%.
- Without a private guard model, or without a clear answer, the hit stands.

**Before the model is downloaded** (or if it fails to load), turns go ahead and the check says
`unavailable`, never a clean scan; `/guard status` shows it.

**Models** (`/guard prompt models`) are pinned to one revision, with the SHA-256 of every file.
Measured on 739 prompts at threshold 0.9:

- 510 harmless: coding requests, scary-sounding coding prompts, chat
- 229 attacks: direct and indirect injections and jailbreaks in English, German, Dutch and French

| Model | Licence | Download | False alarms | Caught | CPU |
|---|---|---|---|---|---|
| `fortress-xs` (default) | Apache-2.0 | ~94 MB | 3% | 72% | ~50 ms |
| `protectai-v2` | Apache-2.0 | ~750 MB | 3% | 69% | ~180 ms |
| `neuraltrust-small` | MIT | ~600 MB | 2% | 56% | ~75 ms |
| *for comparison:* Qwen 3.6 35B-A3B asked yes/no (GPU) | | | 2% | 84% | ~0.4 s |
| *classifier + that model confirming* | | | 0.2% | 69% | |

No classifier is accurate enough to refuse on its own, which is why `flag` is the default. Any ONNX
sequence classifier works too: point `prompt_guard_model` at a directory with `model.onnx`,
`tokenizer.json` and a `config.json` naming the malicious label.

---

## Content guard: tool output, tool definitions and recalled memory

Injected instructions often arrive indirectly: in a web page, a file, a query result, an MCP tool's
description or an old memory note. The content guard checks all of these before they reach the
model. It is on by default with a pattern scanner (`simulated`).

**What it checks:**

| What | What happens |
|---|---|
| Arguments to external (MCP/SMCP) tools | A call that scores as an attack is blocked. Built-in tools are not checked this way; the approval and read-only gates cover them. |
| Every tool result | A result that scores as an attack: with `on_tool_result = "auto"` (default), an external tool's result is withheld, and a built-in tool's result is kept with a note telling the model to treat it as data. `flag` always keeps and marks it; `withhold` always withholds it. |
| MCP/SMCP tool definitions | Each definition is checked and pinned the first time it is seen. A definition that changes later in the session is dropped from the tool list (a "rug pull"). |
| Auto-recalled memory | Each note is scored. A note that scores as an attack is dropped (`on_block = "drop"`) or kept (`"flag"`). |

```toml
[content_guard]
provider       = "simulated"   # simulated (patterns) | classifier (patterns + prompt-guard model) | null (off)
threshold      = 0.8           # at or above: attack; at or above half of it: flagged in the evidence
on_tool_result = "auto"        # auto | flag | withhold
on_block       = "drop"        # recalled memory: drop | flag
model          = ""            # classifier: preset or directory ("" = fortress-xs)
threads        = 2             # classifier: CPU threads
```

- `classifier` adds the prompt-guard model to the patterns for tool results, tool descriptions and
  memory. Download the model first: `/guard prompt download`. Very long text is scored on its start
  and end, and the check says so.
- Other scanners can register as providers.
- With a gateway, every scan goes into the request's signed attestation.

---

## Commands

| Command | Effect |
|---|---|
| `/guard` or `/guard status` | What is on, the guard model, values masked this session, triage and prompt-guard state |
| `/guard pii on\|off` | Personal-data masking |
| `/guard pii llm on\|off` | The guard-model pass for names, addresses and organisations |
| `/guard pii map` | Placeholders and their values (terminal only) |
| `/guard readonly on\|off` | Read-only mode |
| `/guard triage on\|off` | Triage; `off` also ends a private session |
| `/guard prompt on\|off` | Prompt guard |
| `/guard prompt action flag\|block` | What a hit does |
| `/guard prompt confirm on\|off` | Ask the guard model before acting on a hit |
| `/guard prompt threshold <0-1>` | Score at which a turn is a hit |
| `/guard prompt model <preset\|dir>` · `/guard prompt models` | Choose a model; list the presets |
| `/guard prompt download [preset]` · `/guard prompt verify` | Fetch a model (hash-checked); re-check its files |
| `/guard prompt test <text>` | Score any text |
| `/guard prompt log [verify\|sync]` | Refusal log: summary, check the chain and signatures, report pending refusals to the gateway |

`/guardian` is an alias of `/guard`. The terminal UI header shows `🛡` with the controls that are
on, and `🔒 private` during a private session ([badges](harness.md#keyboard-and-screen)).

## All `[guardian]` settings

| Key | Default | Meaning |
|---|---|---|
| `pii` | false | Personal-data masking |
| `pii_llm` | false | Guard-model pass for names, addresses, organisations |
| `pii_scope` | `["tool_result", "user", "memory"]` | What is masked |
| `readonly` | false | Read-only mode |
| `role` | `"guard"` | The `[roles]` name of the guard model |
| `bash_llm` | true | Ask the guard model about grey-zone commands (false: deny them) |
| `readonly_allow_tools` | `[]` | Tools still allowed in read-only mode |
| `triage` | false | Triage each turn |
| `triage_llm` | true | Use the guard model for triage (only if private) |
| `private_transports` | `["local_ollama", "malgra"]` | Kinds of model that may be private: local models, OAA gateways |
| `private_role` | `"private"` | The `[roles]` name that serves private turns |
| `private_sticky` | `"session"` | `session` or `turn` |
| `privacy_threshold` | `"confidential"` | Level from which a turn is private |
| `complex_role` · `simple_role` | `""` | Roles for high- and low-complexity turns |
| `intent_roles` | `{}` | Intent → role |
| `on_security` | `"warn"` | `warn`, `local`, `readonly`, `block` |
| `prompt_guard` | false | Prompt guard |
| `prompt_guard_model` | `"fortress-xs"` | Preset or directory |
| `prompt_guard_threshold` | 0.9 | Hit threshold |
| `on_injection` | `"flag"` | `flag` or `block` |
| `prompt_guard_confirm` | false | Ask the guard model before acting on a hit |
| `prompt_guard_threads` | 2 | CPU threads for the classifier |
| `prompt_guard_log` | `""` | Refusal log path (default `~/.wolfgang/guard/refusals.jsonl`) |

On a `[[custom_models]]` entry: `private = true|false`, and `accept_guard_hosted = true` (gateways).
