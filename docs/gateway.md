# Working with an OAA gateway


An [OAA](https://github.com/KellerKev/OAA) gateway is a governance gateway for AI traffic that implements the
[Open Agent Attestation (OAA)](https://github.com/KellerKev/OAA) specifications; Wolfgang is
the open reference agent for them. The `X-Malgra-*` header names and the `malgra` backend name are
protocol identifiers fixed by OAA, not a product requirement.
It speaks the protocol **natively** — no extra dependencies (it reuses `cryptography` and `pyjwt`,
already present) — across two independent, opt-in features.

### Connect in one command

```bash
wolfgang provider add oaa-gateway https://gateway.example \
  --keys-url https://operator.example/.well-known/oaa-instance-keys.json
```

Wolfgang reads the gateway's instance key (`/v1/instance-keys`) and, with `--keys-url`, refuses
unless the operator publishes the same key elsewhere (OAA `specs/01` §1). It asks for the API key
once and keeps it in the encrypted store, and adds every chat model the gateway lists (name one
model to add only that), each with the encrypted channel on and the key pinned, so every receipt
is checked against it. With no usable model selected yet, the first becomes the current one.
`--agent-id ID --agent-key FILE` adds the agent identity that signs each request's attestation.
Run it again to pick up models the operator has added since.
`/provider add oaa-gateway …` does the same inside a session. The fields it writes are explained
below.

### 1. Encrypted channel + JWT identity (inference)

The gateway fronts an OpenAI `/chat/completions` endpoint behind an **encrypted channel**
(per-session AES-256-GCM keys, one per direction, from a secret sent with HPKE to an X25519 key
the gateway signs with its instance key; OAA `specs/06` version 3) and **JWT bearer auth** (HS256
shared secret, or RS256 private key). Live token streaming is preserved end-to-end. The diagram
shows version 3, which Wolfgang offers first; version 2 is described below.

```toml
[[custom_models]]
name             = "gateway-model"
endpoint         = "http://localhost:8766"   # gateway base URL
backend          = "malgra"
model_id         = "your-model"                   # model the proxy forwards to

secure           = true                       # use the encrypted channel
handshake_secret = "change-me"                # only if the proxy requires one
# malgra_channel_min = 3                      # accept channel version 3 only (see below)

jwt_alg          = "HS256"                     # HS256 | RS256 (omit all → no auth)
jwt_secret       = "a-long-shared-secret"      # HS256
# jwt_key_file   = "/path/agent.key"           # RS256 (PEM private key) instead
jwt_sub          = "wolfgang"                   # `sub` claim / agent id
```

```text
Wolfgang  ──POST /secure/handshake { versions [3, 2], client_nonce, proof }──▶  gateway
          ◀──{ session_id, X25519 kem_public_key, server_sig by the instance key }──
          ── HPKE-sealed 32-byte secret ──▶  (POST /secure/handshake/finish)
          ◀──{ confirm }: both sides derived the same keys ──
          ── nonce ‖ AES-256-GCM({ headers: Bearer, attestation; body }) ──▶  /chat/completions
          ◀── X-Malgra-Encrypted: stream · X-Malgra-Channel: 3 · receipt, governance headers ──
          ◀── frame: u32(len) ‖ nonce ‖ cipher ─  (decrypted → live SSE tokens)
          ◀── frame: u32(len) ‖ nonce ‖ cipher ─  (last frame: empty, marks the end)
```

Everything is import-guarded and opt-in: drop `secure`/`jwt_*` and you get a plain
OpenAI-compatible path. If the proxy is unreachable, you get a clear error and the
agent keeps running.

#### Hosted gateway: API-key bearer + your own attestation key

A hosted OAA gateway typically authenticates each caller with an ordinary **API key**
while still verifying the agent's **signed per-request attestation**. Set `api_key` and the
gateway sees `Authorization: Bearer <api_key>`; the `jwt_*` key material then signs
`X-Malgra-Attestation` **only** and never becomes the bearer.

```toml
[[custom_models]]
name         = "gateway-coder"
endpoint     = "https://gateway.example.com"   # base URL — Wolfgang appends /chat/completions
backend      = "malgra"                        # (no /v1: an OAA gateway serves at its base;
model_id     = "qwen3-coder"                   #  ".../v1" only if the gateway is mounted there)

api_key      = "${secret:GATEWAY_API_KEY}"     # bearer — the gateway's caller credential
jwt_alg      = "RS256"                         # attestation signing key (this agent's identity)
jwt_key_file = "~/.wolfgang/agent.key"         #   PEM private key whose public half the gateway pins
jwt_sub      = "wolfgang-alice"                #   `sub` claim = the agent id the gateway knows
# malgra_instance_pubkey = "<hex ed25519>"     # pin the gateway's instance key: verifies receipts
# malgra_require_receipt = true                # use an answer only with a verified receipt (see below)
```

**Bearer precedence** (`wolfgang.plugins.malgra.resolve_bearer`): `api_key` → else `xaa` access token
→ else a self-signed identity JWT (`jwt_secret` HS256 / `jwt_key_file` RS256). Without
`api_key` nothing changes: the JWT is the bearer, as before.

The `xaa` chain needs the user's identity token. The two ways built in are for development and
run only when asked for: a static `id_token` (`WOLFGANG_ALLOW_STATIC_ID_TOKEN=1`) and a login
that posts a user name and nothing else (`idp_login_url` + `user`,
`WOLFGANG_ALLOW_MOCK_IDP_LOGIN=1`).

**Pinned keys.** The gateway's key is pinned on first use in `~/.wolfgang/malgra_keys.json`, or
from configuration. A gateway that later shows another key is refused as an impostor, unless it
rotated its key: Wolfgang asks it for its rotation records (`GET /v1/instance-keys`), each signed
with the key before it, and walks from the key it pinned. If they lead to the key shown, the
rotation is followed: a first-use pin moves to the new key, a configured pin produces a notice to
update `malgra_instance_pubkey`. Receipts signed with the new key verify the same way, and
`/receipts audit … --rotations <file>` audits an export that spans a rotation. If that file is there but cannot be read, or is damaged, Wolfgang refuses to
connect instead of pinning anew: remove the file deliberately to pin every gateway again. Once an
instance key is pinned, from configuration or on first use, a handshake the gateway does not sign
is refused (OAA `specs/06` §1); Wolfgang does not fall back to the handshake's own RSA key.

The attestation is always signed with `jwt_secret` / `jwt_key_file` (`sub` = `jwt_sub`,
`aud` = the endpoint host, `prompt_sha256` over the canonical body, single-use `jti`,
`exp` ≤ 120 s, plus the guard `checks`, provenance `spans`, `mcp` evidence and the sandbox
voucher in `env`). Plaintext `http://` to a non-loopback host is still refused on the
encrypted channel; the hosted case is HTTPS through the gateway's reverse proxy.

Governance headers are read on **both** paths (encrypted channel and plain HTTPS,
streaming included — they are captured as soon as the response starts):
`X-Malgra-PII`, `X-Malgra-Route`, `X-Malgra-Receipt`, `X-Malgra-Sandbox`,
`X-Malgra-Profile`, `X-Malgra-Tenant`. A receipt verifies only when its `request_sha256` is the
hash of the request Wolfgang sent, on both paths (OAA `specs/03` §2). The receipt is verified against
`malgra_instance_pubkey` when pinned, else against the instance key cached on first use
(from an earlier encrypted-channel handshake); with neither it is kept raw but reported as
unverified. `app.get_gateway_info()` exposes the lot (`pii`, `route`, `sandbox`, `profile`,
`tenant`, `receipt`, `receipt_verified`) and the header shows a `🛡 sbx:… profile:… tenant:…✓`
badge (✓ = receipt verified).

### 2. PII redaction + local↔frontier routing

When the gateway is configured to redact PII and route requests, Wolfgang surfaces it
**live in the header** — counts and kinds only, **never the PII values themselves**:

- `🔒 PII×2` — the gateway redacted 2 PII spans (e.g. `EMAIL`, `PHONE`) from the prompt.
- `🏠 local` — the request was served by a local model (kept on-prem).
- `☁ frontier` — the request was bursted to a frontier model.

**Why it matters:** sensitive prompts stay local and PII is stripped before the gateway
forwards to a frontier provider, while non-sensitive or heavy requests can transparently
burst to a bigger model — privacy and cost control, with a visible audit signal, and no
change to how you prompt. (Redaction and routing run in the gateway: run it locally
or on a trusted host, and pin its key, so raw prompts never cross an untrusted boundary.)

### 3. SMCP — secure tool server

Separately, a gateway can run an **[SMCP](https://github.com/KellerKev/smcp) tool server** (the canonical
[SMCP](https://github.com/KellerKev/smcp) protocol, version 4.0 or 3,
`handshake → auth → capability_discovery → tool_invoke`).
Wolfgang ships a **native SMCP client** — no external checkout needed — so tools hosted
by the gateway work without further setup. The client can also forward a client-authorized task to a downstream
federation node via `SMCPClient.federated_forward` (sender-side A2A: signed proof +
forward-secret ECDH + AES-256-GCM), interoperable with the SMCP federation peers. Each forward
carries a signed **delegation chain** (SMCP spec §6): `scope={"permissions": [...], "tools": [...]}`
and `ttl=` hand the next node no more than it needs, and every later hop can only narrow it further.
A long task can report back (SMCP spec §9). Pass `inbox=client.federation_inbox(hmac_secret=...)` to
send a reply ticket bound to the proof. Then fetch the worker's signed results with
`federated_poll_results(target, ticket, inbox, wait=...)`. They are numbered `accepted`, `running`,
`done` or `failed`. Each is checked against the ticket, the task and the worker's key (PS256 when
the peer's key is pinned with `peer_keys`) before it is accepted, and none of them runs anything.

```text
# SMCP 4.0: server_key is the gateway's instance key (GET /v1/attestation, "pubkey");
# api_key is an agent key the gateway issued for SMCP
/smcp add gateway wss://gateway.example:8767 server_key=<64 hex> api_key=<agent key>
# version 3 (one shared secret for the deployment):
/smcp add gateway ws://localhost:8767 secret_key=<the gateway's SMCP secret> api_key=<agent key>
/smcp health          → gateway: ok (3 tools)
/smcp tools gateway   → calculator · reverse_string · …
```

**SMCP 4.0** (OAA `specs/08` profile version 2, SMCP protocol §10) replaces the shared secret with
keys of each party's own:

- the gateway signs the handshake with its instance key, and Wolfgang accepts no other key from it;
  each session gets its own keys from an X25519 exchange, and every message is bound to its place;
- Wolfgang chooses 4.0 when `server_key` is set, when it has spoken 4.0 with that server before (the
  key it learned then is pinned in `~/.wolfgang/smcp_server_keys.json`), or when no `secret_key` is
  configured (the first key is then pinned, with a warning). Once a key is pinned, version 3 is not
  spoken with that server again;
- a server that later shows another key is followed only along its signed rotation records
  (OAA `specs/01` §7), read from `keys_url` when set (the operator's key document) or else from
  `GET /v1/instance-keys` on the same host: each record is signed with the key before it, and
  the walk must start at a pinned key and end at the key shown. A first-use pin moves to the new
  key; a configured `server_key` gets a notice to update it. `server_key` may name several keys,
  separated by commas, while a rotation is prepared. Anything else is refused as an impostor;
- Wolfgang proves its own key (`~/.wolfgang/smcp_identity.key`, made on first use). Registered at
  the gateway as the agent's client key, it is enough to sign in without an api_key.
  Print it with `python -c "from plugins.smcp_native import identity_public_key as k; print(k())"`.

```text
Wolfgang ── handshake { nonce } ───────▶ gateway SMCP  (ws://…:8767)
         ◀─ handshake { echo nonce } ───            ← server signs + echoes the nonce
         ── auth { api_key }  (Fernet) ─▶            → issues a JWT session token
         ── capability_discovery (JWT) ─▶            → { calculator, reverse_string, … }
         ── tool_invoke { JWT, args } ──▶            → { result }   (every msg payload-HMAC-signed both ways)
```

Tools are exposed to the model as `smcp__<server>__<tool>` (e.g.
`smcp__gateway__calculator`). Ask the agent to "add 2 and 3 with the gateway's calculator
tool" and it dispatches the encrypted call for you. SMCP config lives in its own
`~/.wolfgang/extensions/smcp.json`, separate from MCP.

### The encrypted channel, versions 2 and 3

Wolfgang offers versions 3 and 2 of the channel (OAA `specs/06` §5 and §6) in every handshake and
uses the highest one the gateway knows:

- the `handshake_secret` is proven with an HMAC over a fresh nonce and the time; it is not sent;
- the gateway signs the session with its instance key and confirms the keys both sides derived;
  nothing is sent before that confirmation;
- each direction has its own key, and every message is bound to the session, its direction, the
  request it belongs to and its position. An answer that belongs to another request, a frame out
  of order and a stream cut short raise an error instead of passing for a complete answer.

Version 3 adds two things:

- the session secret is sent with HPKE (RFC 9180, X25519) to a key the gateway makes for that one
  handshake, instead of with RSA;
- the bearer token and the attestation travel inside the sealed request, not as headers, so they
  are not readable by anything between Wolfgang and the gateway, including a TLS-terminating proxy.

A gateway that knows only version 2 is still served; one that knows only version 1 is refused
unless the model sets `malgra_channel_min = 1`. Nothing steps back silently: once a gateway has
spoken version 3, Wolfgang refuses a lower version from it, and `malgra_channel_min = 3` on the
model requires HPKE from the start. In each case the secret is not handed over in an older form.

### Auditing the gateway's record

Every receipt Wolfgang verifies is kept in `~/.wolfgang/receipts.jsonl` (no request or response
content, only what the gateway signed). Each one pins the ledger at the moment of its response, so
a ledger you are shown later can be checked against them:

```
/receipts                                           how many receipts are kept, per gateway
/receipts audit ledger.jsonl --host gw.example      the whole ledger against your receipts
/receipts audit my-export.jsonl --host gw.example --tenant 42
```

`--host` uses the instance key pinned for that gateway (`--pubkey <hex>` names one directly).
`--tenant <id>` is for an export of your own account's records: each of a tenant's records links
to that tenant's previous one, so a record left out of the export is noticed, and the export must
reach the head your latest receipt pins, otherwise it was cut short. `--slice` is for any other
filtered export, where gaps are expected.

### Requiring a receipt for every answer

A receipt protects only the party that holds it: a request for which the agent kept no receipt
cannot later be shown to be missing from the ledger. With `malgra_require_receipt = true` on a model,
Wolfgang uses an answer only when it carries a receipt that verifies with the gateway's instance key
and is bound to the request sent. An answer without one is refused before any of it is shown, on the
encrypted channel and on plain HTTPS, streaming included, and the turn ends with an error naming the
reason. The option is off by default; it needs the gateway's instance key, pinned or learnt earlier.

A gateway on OAA 1.1 (`specs/14` §1) also signs, on each receipt, how many records of the
request its ledger holds (`records`). Wolfgang checks that count on every verified receipt: a refusal
counted with no record, or an allowed request counted with none when the caller's verified governance
statement says every allowed request is recorded (`audit.passes`), is the gateway's signed word that
it did not record the request. It is logged as a warning and, with `malgra_require_receipt`, the
answer is refused. A receipt without `records`, from an OAA 1.0 gateway, is accepted as before.
A refusal (HTTP 403) is checked the same way: its receipt is verified, kept and counted, and a
missing or bad one is logged; with `malgra_require_receipt` the problem is added to the refusal.
`/receipts audit` reports how many kept receipts the ledger backs with exactly the records they count.

Keeping receipts with this option set is what lets the agent prove, for every request it sent, that
the gateway recorded it, or signed that it did not.
