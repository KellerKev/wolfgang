# Changelog

All notable changes to Wolfgang are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims to
adopt [Semantic Versioning](https://semver.org/) from its first tagged release.

## [0.1.10] — 2026-12-23

### Added

- The policy that governs you, from the gateway's signed governance statement: a statement that
  names `policy.hash` (and, for a credential allowed to read it, `policy.document`, the policy
  itself) is checked (the document must hash to the hash), and every receipt's `policy_hash` must
  be that hash. A statement signed before the receipt is asked for again first; against one signed
  at or after it, another policy under the same `config_hash` and gateway version is reported
  (under another configuration or version the two are not compared). With
  `malgra_require_receipt` such an answer is not used. `/receipts policy` shows the hash and, when
  given, the document. Nothing changes with a gateway whose statement names no policy.

### Changed

- The vendored OAA verifier and vectors are refreshed from OAA 1.5.0 (verifier sha256
  `29eb2fc9…`), and a test holds Wolfgang's own statement and receipt checks to the verdicts of
  its `governance-statement-1.5.json`.

## [0.1.9] — 2026-12-23

### Changed

- The vendored OAA verifier and vectors are refreshed from OAA 1.4.0 (they were from 1.1).
- OAA header names (OAA 1.3, specs/00 §2.1): Wolfgang reads every gateway header under its
  `OAA-` name or its earlier `X-Malgra-` name, and sends its own (the attestation, the channel
  session) under both, with the same value. A response that carries a header under both names
  with different values is not used: one of them was added by someone else. The guard reads the
  gateway's signed request headers by the same rule.

### Fixed

- Receipts are checked against the OAA 1.2 and 1.4 field rules: `caller_id` and `caller_key`
  must be values OAA names, `policy_hash` and `sent_sha256` must be 64 lowercase hex characters,
  `detectors` must be a list of named objects, and a refusal must not name bytes sent to a
  provider. Wolfgang used to accept such receipts as verified.
- A refusal the gateway answers as an answer (HTTP 200 with `OAA-Blocked` or `X-Malgra-Blocked`,
  and a receipt that says `policy: block`, OAA specs/10 §7) was shown as the model's own reply and
  kept in the conversation. It now ends the turn as a refusal, like an HTTP 403:
  `the gateway refused the request (rule: <rule>): <the gateway's text>`. The receipt is verified
  and kept as before, and the request is not sent again.

### Added

- Key commitments pinned on first use (OAA 1.3, specs/01 §7.4): once per run, after the handshake
  verifies the gateway's key, Wolfgang reads the gateway's key document and pins the commitment
  it makes for that key to its successor. A later rotation must go to exactly the committed key,
  so whoever steals the current key cannot rotate it to one of their own; a key document that
  states another commitment for a pinned key is refused. Nothing is pinned while a gateway
  commits to nothing.
- Tests that run the OAA 1.2 and 1.4 receipt vectors through Wolfgang's own receipt and refusal
  checks, the OAA 1.3 key-commitment vectors through its ledger audit and key-rotation
  following, and the posture-with-build vector through its posture check.

## [0.1.8] — 2026-12-17

### Fixed

- The terminal UI's header never showed `[AUTO]`, `[PLAN MODE]` or `[BYPASS]`: text in square
  brackets was read as style markup and dropped. Status lines, your messages, tool calls, tool
  results and thinking lines had the same fault, so a grep pattern like `[a-z]` vanished, and a
  tool line with an unmatched closing tag such as `[/x]` stopped the screen with an error. All of
  them now show their text as it is.

## [0.1.7] — 2026-12-17

### Changed

- The mode key in the terminal UI is Shift+Tab. Ctrl+P still works, except in the VS Code and
  VSCodium terminal, which keeps Ctrl+P for its Quick Open.

### Added

- `[keys]` in the config changes the terminal UI's keys (mode, model, connection, clear, quit,
  copy, paste_image), for example `mode = "f2"`; `""` leaves an action without a key. `/keys`
  shows the keys in effect. A key that is not a key, is set twice, or is kept by the editor
  terminal Wolfgang runs in is reported at start.

## [0.1.6] — 2026-12-17

### Added

- Auto mode, next to approve and plan mode. It answers the approval questions approve mode would ask:
  - **No model needed:** an edit inside the project, or a shell command that only reads, runs. A
    write outside the project, or to a file that decides what runs later or holds secrets, always
    asks you.
  - **Everything else** goes to a check by the model you work with (or `[guardian] auto_role`),
    with only your own messages counting as authorization.
  - **Outcomes:** safe calls run. A risky call you did not ask for is refused back to the model
    with the reason. You are asked when you asked for it, on a repeat, after 3 refusals in a row,
    and whenever the check fails.
  - **Switching:** Ctrl+P cycles Approve → Auto → Plan; also `/mode`, `/auto`, `--auto` and
    `[harness] start_mode`.
  - **Plans:** an approved plan is carried out in the mode it was made from.
- `grep` searches the text of PDFs. A hit names the page and carries the line number `read`
  shows for that line.

### Fixed

- `grep` stopping a pattern that backtracks without end never worked: Python's `re` holds the
  interpreter lock, so the watching thread could not act and Wolfgang hung. The matching now runs
  in its own process, which is ended when it makes no progress on a file for 5 seconds; the
  matches found before that are kept.
- `grep` given a single file searched nothing. Binary files are skipped instead of matched as
  unreadable bytes.

## [0.1.5] — 2026-12-16

### Added

- `read_file` reads PDFs: the text, page by page, with a `--- page N of M ---` line before each
  page and the usual line numbers, offset and limit. Only the pages a read needs are extracted. A
  scanned PDF without text, or one with a password, says so. New dependency: `pypdf` (pure Python).

### Fixed

- `read_file` on an image, an archive or another binary file returned unreadable bytes. It now
  names the file as binary, and for an image points to `/image`.

## [0.1.4] — 2026-12-16

### Changed

- The setup script's help, the README and getting started show Gemini, Groq, Mistral and
  OpenRouter examples.
- The OpenRouter preset recommends DeepSeek V4.1 Flash, GLM 5.3, Kimi K3.1 Pro and Qwen3 Coder
  Next; the Mistral preset recommends Mistral Large.

### Fixed

- The OpenRouter preset's recommended models (Qwen3 Coder Plus, Kimi K2, Devstral Medium) are no
  longer offered, so `--recommended` and `setup.sh openrouter` added nothing. The Mistral preset
  recommended Devstral Medium, which Mistral has retired, and Codestral, which it retires on
  2026-12-31.
- `--recommended` adds the newest model the provider lists when it offers none of the recommended
  ones, instead of nothing.

## [0.1.3] — 2026-12-16

### Changed

- The setup script's help, the README and getting started show OpenAI and Anthropic examples,
  including handing the key over from a password manager.

### Fixed

- Model lists ranked newest first put `gpt-5` ahead of `gpt-5.2`, and dated snapshots
  (`gpt-4o-2024-08-06`) ahead of newer models, so a preset added without a model id could pick
  an older one.

## [0.1.2] — 2026-12-16

### Added

- `scripts/setup.sh`: installs Wolfgang when missing and sets up a provider in one step on Linux
  and macOS (`sh setup.sh ollama`, `sh setup.sh ollama-cloud`, any preset), with the key in the
  encrypted store protected by a key file or a passphrase.
- An `ollama-cloud` preset for Ollama's hosted models (`OLLAMA_API_KEY`), recommending the most
  popular ones that call tools.
- `wolfgang provider add … --recommended` adds every recommended model the provider offers;
  `wolfgang provider show <preset>` prints one preset as `key=value` lines.

- `reasoning = true` on a model entry: OpenAI's o-series and GPT-5 and gpt-oss get
  `max_completion_tokens`, their default temperature and `reasoning_effort`, from `/think effort`
  or the entry's own `reasoning_effort`. The OpenAI and Groq presets set it.

### Changed

- Ctrl+P switches only between Normal and Plan; while bypass is on it turns bypass off. Bypass is
  turned on only by `/bypass` or `--bypass`.
- `glob`, `grep` and `ls` outside the project folder need the same folder read permission as
  `read`; inside the project they still run without asking.
- Each project folder has its own todo list.
- The gateway receipt check for unrecorded allowed requests fetches the gateway's signed
  governance statement by itself, not only when triage is on.
- The plan dialog offers Execute now and Reject; *Execute in background* ran nothing differently.
- `task_step_add` and `task_step_done` are no longer offered to the model: no model-facing tool
  creates a task.

### Fixed

- `wolfgang provider add` from a shell exits with 1 when nothing was added (no key, unknown
  preset, no model).
- The `/provider` usage and help list the OpenAI, Anthropic, Gemini, Groq and Ollama Cloud presets.
- The OpenAI preset's newest models (GPT-5, o-series) refused requests carrying `max_tokens` and
  temperature 0.7.
- `glob` with an absolute pattern searched inside the project instead of at that path.
- `secrets.inject` refuses names that cannot be environment variable names, and says why.

## [0.1.1] — 2026-12-16

### Added

- One-step setup for the large cloud providers: `/provider add openai`, `anthropic`, `gemini`
  and `groq` (also `wolfgang provider add …`). Their models come from the provider's live model
  list, chat models only and newest first; any model id can be named.
- `wolfgang --help` (also `-h` and `wolfgang help`) lists the options and the commands.
- `/skill run <name> <task…>` runs a skill on a task as a sub-agent limited to the skill's
  allowed tools, in the terminal UI and in the plain REPL; without a task it shows the skill.

### Changed

- An unknown command-line option stops with an error instead of being ignored.
- Skills are auto-loaded when their triggers match the conversation's first or latest message
  (before, only the first).
- `/setup` and the `/custom` help point to `/provider add` for hosted providers;
  `/custom add` is for keyless endpoints.
- The kept gateway receipts (`~/.wolfgang/receipts.jsonl`) are a control file: the agent's
  write and edit tools refuse them.
- The documentation was reviewed against the code and rewritten where it was wrong, stale or
  incomplete; hosted providers, self-hosted and local models are described as equal choices.

### Fixed

- `/receipts audit --host` and `/receipts posture --host` also use a gateway key pinned in
  config.toml (as `provider add oaa-gateway` writes it), not only one learnt on first use.
- `wolfgang sandbox keygen` names the launcher id the vouchers carry (`default`).
- The sandbox wizard no longer offers, and profile validation refuses, a proxy implementation
  that is not wired up.
- `wolfgang guard init` on an existing key says so instead of failing with a traceback.
- Ctrl+L in the terminal UI ends a private session, as `/clear` does.
- A provider whose OpenAI-compatible API sits under its own versioned path (Google's
  `…/v1beta/openai`) is called at the right address.
- Tests no longer write to the developer's real `~/.wolfgang/wolfgang.log`.
- A local runtime preset pointed at another machine (`wolfgang provider add vllm <model>
  http://gpu-box:8000/v1`) is written as a keyless local server, instead of an entry that asks
  for an API key.
- `wolfgang provider add …` from a shell makes the new model the current one when no usable
  model is selected yet, as the gateway preset already did.
- The `memory_write` tool works: the model's calls to save a note failed with a `TypeError`
  since 0.1.0.
- The plain REPL (`--no-tui`) asks before a gated tool runs (allow once, for the session,
  always, or deny), as the terminal UI does; before, every write, edit and command not granted
  already was denied without asking.

## [0.1.0] — first public release

The first public release of Wolfgang, the reference agent for Open Agent Attestation (OAA),
published on 2026-12-16.

### Installing and updating
- **On PyPI as `wolfgang-agent`**, with one command, `wolfgang` (`uv tool install wolfgang-agent`).
  The code is the `wolfgang` package; guard, sandbox, secrets, provider and update are
  sub-commands of `wolfgang`.
- **`wolfgang update`** installs a release only when its SHA-256 matches PyPI and PyPI's signed
  provenance shows Wolfgang's own publish workflow built it; a daily check shows a notice at the
  next start (can be switched off); patch releases can install themselves (`[update] auto`).
- **`wolfgang provider add oaa-gateway <url>`** connects to any OAA gateway in one command:
  encrypted channel on, instance key pinned and compared with the operator's published copy,
  and every model the gateway lists in the model picker.
- **The secret store finds its keyfile** at `~/.config/wolfgang/secrets.key` when no passphrase or
  `WOLFGANG_SECRETS_KEY_FILE` is set, so a machine set up once needs nothing in the environment.

### Security and privacy
- **Signed request attestations** (OAA spec 04): every request to an OAA gateway carries the
  controls applied, bound to the request body, single use and short-lived. Receipts returned by
  the gateway are verified (spec 03).
- **Required receipts** (`malgra_require_receipt`): an answer is used only with a verified receipt
  bound to the request sent. The record count a receipt carries under OAA 1.1 (spec 14)
  is checked on every receipt and by `/receipts audit`.
- **Refusals' receipts are checked and kept too**: a 403's receipt is verified, kept for
  `/receipts audit` and its count checked; a missing or bad one is flagged, the refusal stays.
- **Prompt guard**: a small local classifier (ONNX on the CPU) scores every user turn for prompt
  injection before any model sees it. It flags the turn for the gateway, or refuses it locally
  with a signed, hash-chained refusal log. Three pinned, hash-checked model presets.
- **Triage and private routing**: each turn is classified for privacy and risk; a private turn
  reaches only a model the organisation controls, or is refused.
- **Personal-data masking** with stable placeholders, a deterministic tier and an optional
  local-model tier.
- **Read-only mode**: mutating tools are denied; shell commands are judged by their options, and
  a command with its own rule passes only with options that rule knows.
- **Content guard** for recalled memory, tool output and tool descriptions, with an open provider
  interface and a classifier provider.
- **Sandboxes** (podman, preview) with an egress allowlist and a launcher-signed voucher (OAA spec 05).
  Each run has its own sandbox key, held only in the agent's memory, and every request carries a
  proof made with it; the voucher states the image digest.
- **Approvals** for shell commands, file access by directory, web search, lakehouse queries and
  external tools. "Always allow" on a command word does not cover programs that run other
  programs through their arguments (`git`, `find`, `env`, interpreters, build tools); for those it
  means the exact command line. Credential paths are refused by the file and search tools, and
  Wolfgang's own control files (grants, hooks, sandbox profiles, pinned keys) cannot be written
  by the agent. Shell commands run without Wolfgang's own secrets in their environment.
- **Encrypted secrets store**; configuration refers to secrets by name.
- **Guard service** (`pixi run guard`): judges requests on the organisation's own model and signs
  every verdict (OAA spec 11).
- **Receipts and ledger audit** with OAA's reference verifier, included unchanged
  (`plugins/malgra/oaa_verify.py`): hash chain, tenant chains, key rotation, restores and
  retention (OAA specs 01, 03, 12); `/receipts posture` checks a gateway's posture statement
  (spec 02).

### Tools and agents
- **SMCP 4.0** tool channel (OAA spec 08 profile version 2): identity keys instead of a shared secret,
  keys per session, every message bound to its place; Wolfgang pins the server's key and proves its own.
- **SMCP v3** tool channel: encrypted and signed in both directions, with sender-side federation,
  signed delegation chains whose permissions only narrow, and signed results returned to the
  sender (OAA spec 08).
- **MCP** servers over http, sse and stdio; **skills** with scoped tools and a knowledge base.
- **Agent harness**: plan mode, self-verification with the project's tests, sub-agents, model
  roles and an orchestrator mode, user hooks, a todo list, undo.
- **Memory**: a Zettelkasten graph memory with semantic recall, pruning and consolidation.
- **Data**: SQL over lakehouses and databases with lakesh. Queries need approval per catalog;
  a query that reads files or URLs is approved one at a time, and DuckDB's local file access is
  switched off once the catalog is attached.

### Models
- Local models (Ollama, LM Studio, llama.cpp, vLLM), any OpenAI-compatible endpoint, provider
  presets (`/provider add`), auto-discovery of an endpoint's models, and OAA gateways with an
  encrypted, server-authenticated channel (version 2: one key per direction, every message bound
  to its request and position, the shared secret proven instead of sent; version 3 adds HPKE key
  transport and seals the bearer and the attestation inside the request; version 1 only when a
  model allows it with `malgra_channel_min = 1`).
