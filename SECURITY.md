# Security Policy

## Reporting a vulnerability

Please report security issues privately, never in a public issue:

- the repository's private vulnerability reporting:
  [report a vulnerability](https://github.com/KellerKev/wolfgang/security/advisories/new);
- or the contact page at [kevinkeller.org/contact](https://kevinkeller.org/contact/).

Include reproduction steps and the affected version. Reports are acknowledged, and a fix is
prepared before any public disclosure. Issues in the [Open Agent Attestation (OAA)](https://github.com/KellerKev/OAA) specifications
themselves go through the same channels.

## Supported versions

Security fixes are made for the latest release (currently 0.1.x) and on `main`.

## Security model

Wolfgang drives a language-model tool loop that **reads and writes files, runs shell commands,
queries databases, searches the web and calls external tools on your machine, with your
privileges**. Treat it like any program that runs code on your behalf. Every control below limits
what the agent does without you; none of them makes an approved action safe.

### Approvals and modes

- **Approvals.** `bash`, `read`/`write`/`edit` (by directory), `web_search`, `lakesh_query` (by
  catalog profile) and external tools (`mcp__*`, `smcp__*`) need your approval. Decisions are kept
  per working directory in `~/.wolfgang/extensions/permissions.json` (written `0600`). A store that
  is group- or world-writable or owned by someone else is ignored, and so are grants on `/`, `$HOME`
  or an ancestor of `$HOME`. Without an approval handler (a script, a pipe) every gated tool is
  denied.
- **"Always allow" on a command word** covers plain invocations of that command only. Commands with
  shell metacharacters (`;`, `|`, `&`, `` ` ``, `$(`, `${`, redirects, newlines) are approved per
  invocation. So are programs that run other programs through their arguments or options (`git`,
  for example `git -c alias.x='!cmd' x`; `find -exec`; `env`, `xargs`, `sort --compress-program`,
  `awk`, `sed`, interpreters and shells, build tools and package managers): for them, "always"
  means this exact command line.
- **Plan mode** blocks `write`, `edit`, `bash`, `lakesh_query` and external tools until you approve
  a plan. It does not restrict reading.
- **Read-only mode** (`/guard readonly on`) is fail-closed: write tools and unknown tools are
  denied, external tools and `lakesh_query` unless listed in `readonly_allow_tools`, and a shell
  command passes only if it is on a list of commands that only read or if every option it uses is
  classified as read-only. Anything else goes to the guard model, and is denied when there is none.
- **`/undo`** reverts `write` and `edit` only; changes made through `bash` are not checkpointed.
- **Bypass** (`/bypass`, `--yolo`) approves everything for the session. A sandbox profile can
  refuse it (`force_bypass_off`, on by default).

### Files and credentials

- **Credential paths are refused** by `read`, `write`, `edit`, `grep`, `glob` and `ls`, whatever
  the approval: SSH, GPG, cloud and cluster credentials (`~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.azure`,
  `~/.config/gcloud`, `~/.oci`, `~/.kube`, `~/.docker`, rclone, s3cmd, MinIO client, Terraform,
  `~/.vault-token`), Git and registry credentials (`~/.git-credentials`, `~/.config/gh`, `.netrc`,
  `.npmrc`, `.pypirc`, cargo, gem), database password files, password stores, keyrings, browser
  profiles, `.env` files, `*.pem`/`*.key`/`id_*` keys, and Wolfgang's own secrets: the secret
  store, `config.toml`, `extensions/mcp.json` and `smcp.json`, the pinned gateway keys
  (`malgra_keys.json`), and the guard and launcher keys. Override with
  `WOLFGANG_ALLOW_SENSITIVE_PATHS=1`. This does not constrain `bash`.
- **Wolfgang's control files are not writable by the agent.** `write` and `edit` refuse these
  paths in `~/.wolfgang/`, even with approval and even with the override:
  - `extensions/` (including `permissions.json`);
  - `hooks/`, `sandboxes/`, `skills/` and `plugins/`;
  - `system_prompt.md` and `config.toml`;
  - `smcp_server_keys.json` and `malgra_keys.json`;
  - `receipts.jsonl`;
  - `secrets/`, `guard/` and `sandbox/`.

  So an injected instruction cannot widen the agent's own grants, add a hook, re-pin a server key or
  remove a kept receipt. Edit them yourself. A `bash` command you approve can still write them.
- **Secrets.** API keys live in an encrypted store, and the configuration holds only
  `${secret:NAME}` references to them. Provider presets store keys this way.
  - The store is encrypted with Fernet. Its key is derived with scrypt from a passphrase, or read
    from a keyfile (`WOLFGANG_SECRETS_KEY_FILE`, or `~/.config/wolfgang/secrets.key`).
  - A reference is resolved from the environment first, then from the store.
  - Migrate plain-text keys with `wolfgang secrets import`.
  - Shell commands run without Wolfgang's own secrets in their environment.

  See [the secret store](docs/SANDBOX.md#secrets). The log (`~/.wolfgang/wolfgang.log`) is at
  `INFO`; `WOLFGANG_DEBUG=1` adds HTTP metadata.

### Data leaving the machine

- **Web search** sends the query to a search engine and fetches result pages. It needs approval,
  blocks non-public addresses (loopback, private ranges, link-local including cloud metadata), does
  not follow redirects, and keeps to `allowed_domains` when given. Fetched content is untrusted.
- **lakesh (DuckDB) queries** reach the catalog, its metadata database and object storage, and
  DuckDB can read any local file or URL. `lakesh_query` therefore needs approval per profile; a
  query that uses a file or URL reader (`read_text`, `read_csv`, `glob`, a path used as a table, …),
  as DuckDB's own parser reads it, is never covered by a profile grant and is approved per query.
  After the catalog is attached, DuckDB's local file access is switched off and its configuration
  locked (`[lakesh] harden_engine`). Only one read statement is accepted unless
  `[lakesh] allow_writes = true`.
- **Private sessions** (opt-in, `[guardian] triage = true`). A turn classified as private
  (deterministic hits always count) makes the session private: every inference, including
  sub-agents and compaction, may only reach a private model, else it is redirected to the
  `private` role or refused. Web search is refused, `lakesh_query` is refused unless every
  endpoint of the profile is on the machine or a private network, and file or URL queries are
  refused. Classification depends on the local model; deterministic checks only raise the verdict.
  `/clear` ends the private session.
- **Codebase search** (`wolfgang/plugins/code_rag`) keeps its index under `~/.wolfgang/code_index/`, skips
  secret-looking files, and uses a remote embedding provider only with
  `[code_rag] allow_remote_embeddings = true`.

### Code that runs with Wolfgang's privileges

- **Plugins.** Anything in `wolfgang/plugins/<name>/`, modules named in `[plugins]`/`[providers] modules`,
  and, only if you opt in with `use_entry_points`, installed packages registered to the
  `wolfgang.*` entry-point groups run as part of Wolfgang at start, without signing or an allowlist.
- **An external [SMCP](https://github.com/KellerKev/smcp) client** is imported from a path someone named (a server's `smcp_path`,
  `[smcp] path` or `SMCP_PATH`), and runs with the agent's privileges. No directory is searched
  implicitly. Wolfgang's own SMCP implementation (`wolfgang/plugins/smcp_native`) needs none of this.
- **User hooks** run the commands you configure. They are policy you write, not a boundary: a hook
  that fails, times out or exits with anything but 0 or 2 is logged and treated as allow, so that a
  broken hook does not stop the agent. A pre-tool hook can deny or modify a call, never approve it.
- Treat the `wolfgang/plugins/` directory, the configuration, the hooks and your Python
  environment as trusted.

### Prompt injection

Tool output (files, web pages, query rows, MCP results) goes back to the model, and a determined
injection in it can try to steer the agent. Untrusted web content is marked as such, the content
guard can flag or withhold tool output, and the prompt guard scores user turns; none of these is
complete. **The approval of the next action is the backstop.** Review approvals after the agent
has read untrusted content, and prefer plan mode or read-only mode in unfamiliar repositories.

### Sandbox (preview)

The podman sandbox (`docs/SANDBOX.md`) runs Wolfgang with a read-only root filesystem, no
capabilities, read-only configuration, hooks and system prompt, and a network mode of none, an
egress allowlist through a proxy, or open. A launcher-signed voucher states the posture, the image
digest and a per-run sandbox key; the key is handed to Wolfgang once, the key file is then emptied,
and Wolfgang's process is marked not dumpable. The launcher's host and the launcher key are
trusted. Code running inside the Wolfgang process (a plugin, a hook) can use the sandbox key while
the container runs. The sandbox is a preview: its configuration and vouchers may change.

### Guard service

`wolfgang guard` judges requests on a model the organisation chooses and controls, either
self-hosted or under its own cloud provider account. It signs each verdict with the organisation's
key (OAA spec 11).

- It reads the full request text.
- On loopback it accepts requests from any local process, unless a token is configured.
- On any other address it does not start without `gateway_pubkey`.
- With `gateway_pubkey` it serves a `POST` request only if the gateway signed it.
  `GET /v1/guard/health` still answers any caller that can reach the port; its token carries no
  verdict.

Keep it on loopback behind the tunnel agent, and pin the gateway. See [docs/guard.md](docs/guard.md).

## OAA gateways and SMCP

OAA gateways, whether self-run or hosted, and cloud providers reached through them, are fully
supported. The controls below decide what reaches them and what evidence you keep. The
`X-Malgra-*` header names, the `backend = "malgra"` setting and the `malgra_*` keys are protocol
identifiers fixed by the [OAA specifications](https://github.com/KellerKev/OAA); any OAA gateway
implements them. Each bullet starts with a plain summary; the details follow for reviewers.
[docs/gateway.md](docs/gateway.md) explains the setup.

- **Encrypted channel** (OAA spec 06). *In short: requests and answers are sealed between Wolfgang
  and the gateway, and Wolfgang refuses impostor gateways and older, weaker channel versions.*
  Version 1: RSA-2048-OAEP wraps a per-session AES-256-GCM
  key; the gateway's ed25519 instance key signs the ephemeral RSA key, and Wolfgang pins the
  instance key (`malgra_instance_pubkey`, else on first use). Version 2: one key per direction,
  every message bound to its request and its position, a stream that ends early fails, and the
  handshake secret is proven, not sent. Version 3: HPKE key transport; the bearer token and the
  attestation travel inside the sealed body. Once a gateway has spoken version 2 or 3, a lower
  version is refused. By default (`malgra_channel_min = 2`) version 1 is refused from the first
  contact, since its handshake sends the handshake secret in the request body (inside TLS);
  `malgra_channel_min = 1` allows it for an old gateway, `3` requires HPKE. Keys
  under 2048 bits and plaintext `http://` to non-loopback hosts are refused.
- **Request attestations** (spec 04). *In short: with a key configured, each request carries your
  agent's signature over exactly that request, so a gateway can tell your agent from anyone holding
  the API key.* They are signed when an attestation key is configured
  (`jwt_key_file` for RS256, which anyone holding the public key can verify; `jwt_secret` for
  HS256, which only the gateway can). Without one the request is sent unsigned and a warning is
  logged. An attestation binds the RFC 8785 canonical form of the request body, is single-use and
  short-lived, and states what the agent declares; a sandbox and a gateway that checks requests
  independently are what make it more than a declaration.
- **Receipts and the ledger.** *In short: the gateway signs a receipt for each request, Wolfgang
  keeps them, and you can later prove the gateway's record was not rewritten.* Receipts are verified
  against the pinned instance key and kept in `~/.wolfgang/receipts.jsonl`, which the agent's write
  and edit tools refuse to change.
  - `/receipts audit` checks a gateway's ledger against them with OAA's reference verifier, which
    is vendored as `wolfgang/plugins/malgra/oaa_verify.py` and also runs offline as
    `python -m wolfgang.plugins.malgra.oaa_verify`.
  - With `malgra_require_receipt = true`, some answers are refused before they are shown: one
    without a verified receipt bound to the request, and one whose receipt counts no ledger record
    for the request (OAA 1.1, specs/14 §1).
  - Masking and routing happen on the gateway. Use a gateway you run, or a hosted one whose
    operator you trust, and pin its key.
- **SMCP** (spec 08). *In short: tool calls to SMCP servers are encrypted and signed both ways, and
  the server proves who it is.*
  - **SMCP v3**: Fernet-encrypted messages under a pre-shared secret, an HMAC over each message's
    canonical payload in both directions, mutual proof of the secret, and a client nonce the server
    echoes.
  - **SMCP 4.0** (spec 08 profile version 2): identity keys instead of a shared secret, keys per
    session, and every message bound to its place. Wolfgang pins the server's key in
    `~/.wolfgang/smcp_server_keys.json` and proves its own.
  - Plain `ws://` to a server that is not on this machine is refused; use `wss://`. The override
    `WOLFGANG_ALLOW_PLAINTEXT_WS=1` is for trusted networks only.

## Hardening tips

- Work in a dedicated project directory; prefer "Allow once" or "for this session" to "Always".
- Local models, self-hosted models, cloud providers and OAA gateways are all supported. For
  confidential work:
  - turn on triage, so private turns go only to private models: one on this machine or your
    private network, or a gateway that states it keeps them (see [Guardian](docs/guardian.md));
  - when you use an OAA gateway, whether you run it or it is hosted by an operator you trust, pin
    its key. `malgra_channel_min` is 2 by default; 3 requires HPKE.
- Use `wss://` and `https://` for any non-loopback SMCP or gateway endpoint; keep `secret_key` and
  `jwt_secret` out of shared checkouts.
- In a sandbox, prefer `proxy` mode with only your model provider's or gateway's host in
  `egress_allow`.
- Use `WOLFGANG_ALLOW_SENSITIVE_PATHS` and `WOLFGANG_DEBUG` only when you understand the tradeoff.
