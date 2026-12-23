# Working with an OAA gateway

An OAA gateway sits between Wolfgang and your models. Through one, every request can be checked,
masked and routed before it reaches a model, and you get signed evidence of what happened to it.
Wolfgang is the open reference agent for the
[Open Agent Attestation (OAA)](https://github.com/KellerKev/OAA) specifications: open specifications,
test vectors and an offline verifier for evidence of what agents and gateways did. Any gateway that
implements them works with Wolfgang.

It works the same with a gateway you run yourself and with a hosted gateway. Behind the gateway,
local and cloud models are both fine. Wolfgang needs no extra packages for any of this.

**Terms used on this page**

| Term | Meaning |
|---|---|
| gateway | A server between the agent and the models, implementing OAA: it checks, masks, routes and records requests. |
| instance key | The gateway's long-term ed25519 signing key. Wolfgang remembers it ("pins" it) and refuses a gateway that shows another key, unless the gateway proves a key rotation. |
| attestation | A short-lived token Wolfgang signs for each request: which agent sent exactly this request body, and what its own checks found (OAA spec 04). |
| receipt | The gateway's signed record of how it handled one request: route, masking, policy, and its place in the ledger (OAA spec 03). |
| ledger | The gateway's append-only, hash-chained log of decisions. Your kept receipts let you check that it was not rewritten (OAA spec 01). |
| encrypted channel | Requests and answers sealed between Wolfgang and the gateway, readable by nothing in between, not even a TLS-terminating proxy (OAA spec 06). |
| `malgra` | The backend id of OAA gateways in `config.toml` (`backend = "malgra"`). The `malgra_*` setting names are fixed identifiers. OAA's headers are named `OAA-*` since OAA 1.3 and `X-Malgra-*` before; see [Header names](#header-names). |

## Connect in one command

**Why:** one command sets up a gateway model with the encrypted channel on, the gateway's key
pinned and every answer's receipt checked. You type no TOML.

```bash
wolfgang provider add oaa-gateway https://gateway.example \
  --keys-url https://operator.example/.well-known/oaa-instance-keys.json
```

What it does, in order:

1. Reads the gateway's instance key from `https://gateway.example/v1/instance-keys` (the `current`
   field). With `--keys-url`, it also reads the key the operator publishes elsewhere and adds
   nothing unless the two are equal (OAA spec 01 §1). Without `--keys-url`, it prints the key so
   that you can compare it yourself.
2. Gets the gateway's API key. It is looked up in the environment, then in the encrypted secret
   store, under `OAA_GATEWAY_<HOST>`: the gateway's host name in capitals, with every other
   character turned into `_`. For example, `gateway.example.com` becomes
   `OAA_GATEWAY_GATEWAY_EXAMPLE_COM`. If it is in neither, the command asks for it once and stores
   it. `config.toml` only ever holds the reference `${secret:OAA_GATEWAY_…}`.
3. Lists the gateway's models (`/v1/models`, skipping embedding and reranking models) and adds every
   one as a `[[custom_models]]` entry named `<gateway>-<model>`. For `api.example.eu` the name is
   `example-<model>`. Name one model after the URL to add only that one.
4. Writes each entry with `secure = true` (the encrypted channel) and
   `malgra_instance_pubkey = <the key>`, so every receipt is checked against that key.
5. If no usable model is selected yet, the first one added becomes the current model.

| Option | What it does |
|---|---|
| `<URL>` | The gateway's base URL. It must be `https://`; plain `http://` is accepted only for `localhost`, `127.0.0.1` and `::1`. A trailing `/v1` is removed. |
| `[model]` | Add only this model. |
| `--keys-url URL` | The operator's published key document. The gateway's key must match it. |
| `--agent-id ID` | Your agent's id at the gateway, written as `jwt_sub`. |
| `--agent-key FILE` | Your agent's private key, written as `jwt_key_file`: it signs each request's attestation. See [Signing requests as your agent](#signing-requests-as-your-agent). Use it together with `--agent-id`. |
| `--jwt-alg ALG` | The signing algorithm for `--agent-key`. Default `RS256`. |
| `--name N` | The entry's name, when one model is added. |
| `--key-stdin` | Command line only: read the API key from the first line of stdin and store it, for scripts. |

Run the command again to pick up models the operator has added since. Each run reads the
gateway's key again, so pass `--keys-url` every time if you want that key compared.

`wolfgang provider rm oaa-gateway` removes the models of **every** gateway added this way. The
`OAA_GATEWAY_*` secrets stay in the store; remove them with `wolfgang secrets rm <NAME>`.

Inside a session, `/provider add oaa-gateway …` does the same, with one difference: the terminal
UI cannot ask for the API key. Store it first, with `wolfgang secrets set OAA_GATEWAY_<HOST>` or an
exported variable. The plain REPL (`--no-tui`) can ask. Other providers are covered in
[Getting started](getting-started.md).

## Signing requests as your agent

**Why:** with an attestation key, every request carries your agent's signature over exactly the
request body it sent. The gateway can then tell your agent apart from anyone holding just the API
key, and it can verify the checks Wolfgang ran (personal-data masking, triage, prompt guard, the
sandbox voucher). Without a key, requests go out unsigned, and Wolfgang logs a warning once per
gateway.

1. Make a key pair:

   ```bash
   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out ~/.wolfgang/agent.key
   chmod 600 ~/.wolfgang/agent.key
   openssl pkey -in ~/.wolfgang/agent.key -pubout -out agent.pub.pem
   ```

2. Register `agent.pub.pem` with the gateway under an agent id. Your gateway's operator, or its
   console, tells you how.
3. Connect with both:

   ```bash
   wolfgang provider add oaa-gateway https://gateway.example \
     --agent-id wolfgang-alice --agent-key ~/.wolfgang/agent.key
   ```

Each attestation (OAA spec 04) is a JWT typed `oaa-att+jwt` with these claims:

- `sub`: the agent id (`jwt_sub`, default `wolfgang`);
- `aud`: the gateway's host name;
- `prompt_sha256`: a hash of the request body in its RFC 8785 canonical form;
- `jti`: a single-use id;
- `exp`: at most 120 seconds after it was issued;
- the guard `checks`, provenance `spans` and `mcp` evidence;
- the sandbox voucher in `env`, when Wolfgang runs in a [sandbox](SANDBOX.md).

Wolfgang's own file tools refuse to read `*.key` files.

Instead of an RSA key you can use a shared secret, `jwt_secret` with HS256. Only the gateway can
verify that kind of signature, whereas anyone holding the public key can verify an RS256 one.

## Manual configuration

**Why:** for a gateway you run for development, a gateway behind a custom path, or settings the
preset does not write. Everything here goes into a `[[custom_models]]` entry in
`~/.wolfgang/config.toml`.

### Hosted gateway: API-key bearer + your own attestation key

This is what `provider add oaa-gateway` writes. A hosted gateway usually identifies each caller by
an ordinary API key, and still verifies the agent's signed attestation:

```toml
[[custom_models]]
name                   = "example-qwen3-coder"
endpoint               = "https://gateway.example.com"  # base URL; Wolfgang appends /chat/completions
backend                = "malgra"                      # an OAA gateway
model_id               = "qwen3-coder"
secure                 = true                          # the encrypted channel
api_key                = "${secret:OAA_GATEWAY_GATEWAY_EXAMPLE_COM}"   # the bearer token
malgra_instance_pubkey = "<64 hex>"                    # the pinned instance key
jwt_alg                = "RS256"                       # attestation signing key (your agent's identity)
jwt_key_file           = "~/.wolfgang/agent.key"
jwt_sub                = "wolfgang-alice"              # the agent id the gateway knows
# malgra_require_receipt = true                        # use an answer only with a verified receipt
```

An OAA gateway serves `/chat/completions` at its base URL. Give an endpoint ending in `/v1` only if
the gateway is mounted there.

### A gateway you run: shared secrets

```toml
[[custom_models]]
name             = "gateway-model"
endpoint         = "http://localhost:8766"
backend          = "malgra"
model_id         = "your-model"
secure           = true
handshake_secret = "change-me"            # only if the gateway requires one
jwt_alg          = "HS256"
jwt_secret       = "a-long-shared-secret" # or jwt_key_file for RS256
jwt_sub          = "wolfgang"
```

Leave out `secure` and the `jwt_*` keys and you get a plain OpenAI-compatible path. The gateway's
headers and receipts are still read on that path. If the gateway cannot be reached, you get a
clear error and the session goes on.

### All settings of a gateway model

| Key | Default | What it does |
|---|---|---|
| `backend` | | `"malgra"` marks the entry as an OAA gateway. |
| `endpoint` | | The gateway's base URL. |
| `model_id` | | The model the gateway serves. |
| `secure` | off | Use the encrypted channel (see below). |
| `handshake_secret` | none | A pre-shared secret some gateways require for the channel. It is proven, never sent. |
| `malgra_channel_min` | `2` | The lowest channel version accepted: `1` allows an old gateway, `3` requires HPKE. |
| `malgra_instance_pubkey` | none | The pinned instance key (64 hex). Without it, the key is pinned on first use. |
| `malgra_pubkey_sha256` | none | Old gateways that do not sign their handshake: the SHA-256 fingerprint of their RSA handshake key. Without it, that key is pinned on first use. |
| `malgra_require_receipt` | `false` | Use an answer only with a verified receipt bound to the request (see [Requiring a receipt](#requiring-a-receipt-for-every-answer)). |
| `api_key` | none | The bearer token. |
| `jwt_alg` | `HS256` with `jwt_secret`, `RS256` with `jwt_key_file` | The attestation's signing algorithm. |
| `jwt_secret` / `jwt_key_file` | none | The attestation key: a shared secret, or a PEM private key. |
| `jwt_sub` (alias `agent_id`) | `wolfgang` | The agent id. |
| `xaa` | none | Get the bearer token from an identity provider (see below). |
| `accept_guard_hosted`, `private` | | Used by triage for private turns; see [Guardian](guardian.md). |

The usual model settings (`tools`, `context_window`, `temperature`, `max_tokens`, `extra_headers`)
are in the [configuration reference](reference.md).

**Bearer precedence.** The `Authorization: Bearer` value is chosen in this order:

1. `api_key`;
2. otherwise, an `xaa` access token;
3. otherwise, a self-signed identity JWT made from `jwt_secret` or `jwt_key_file`.

With `api_key` set, the `jwt_*` key signs only the attestation.

**XAA (Cross-App Access).** An `xaa` block obtains a user-scoped access token from your identity
provider in place of a static key, in two steps:

1. Exchange the user's identity token at the identity provider (`token_url`, `client_id`,
   `audience`, `scope`).
2. Redeem the result at the gateway's token endpoint (`resource_token_url`, default
   `<endpoint>/oauth/token`).

Wolfgang currently has only development sources for the user's identity token, and each runs only
when explicitly allowed:

- a static `id_token`, with `WOLFGANG_ALLOW_STATIC_ID_TOKEN=1`;
- a login that posts only a user name (`idp_login_url` + `user`), with
  `WOLFGANG_ALLOW_MOCK_IDP_LOGIN=1`.

For production use, use `api_key`. The same `xaa` block also works on SMCP and MCP servers.

### The encrypted channel

**Why:** the request, the answer, the bearer token and the attestation are sealed between Wolfgang
and the gateway. A TLS-terminating proxy, a load balancer or a log in between sees none of them.
Live token streaming still works.

```text
Wolfgang  ──POST /secure/handshake { versions [3, 2], client_nonce, ts, proof }──▶  gateway
          ◀──{ session_id, X25519 kem_public_key, server_sig by the instance key }──
          ── HPKE-sealed 32-byte secret ──▶  (POST /secure/handshake/finish)
          ◀──{ confirm }: both sides derived the same keys ──
          ── nonce ‖ AES-256-GCM({ headers: Bearer, attestation; body }) ──▶  /chat/completions
          ◀── OAA-Encrypted: stream · receipt and governance headers ──
          ◀── frame: u32(len) ‖ nonce ‖ cipher ─  (decrypted → live tokens)
          ◀── frame: u32(len) ‖ nonce ‖ cipher ─  (last frame: empty, marks the end)
```

Wolfgang offers versions 3 and 2 (OAA spec 06 §5, §6) and uses the highest one the gateway knows.

- **Both versions:**
  - the `handshake_secret` is proven with an HMAC over a fresh nonce and the time, and is never
    sent;
  - the gateway signs the session with its instance key and confirms the keys both sides derived,
    and nothing is sent before that confirmation;
  - each direction has its own key, and every message is bound to the session, its direction, its
    request and its position;
  - an answer to another request, a frame out of order, or a stream cut short raises an error
    instead of passing as a complete answer.
- **Version 3 adds:**
  - the session secret travels with HPKE (RFC 9180, X25519) to a key the gateway makes for that one
    handshake, instead of with RSA;
  - the bearer token and the attestation travel inside the sealed request, not as headers.
- **Downgrades:**
  - a gateway that only knows version 2 is still served;
  - one that only knows version 1 is refused unless `malgra_channel_min = 1`;
  - once a gateway has spoken version 3 (or 2), Wolfgang refuses a lower version from it;
  - `malgra_channel_min = 3` requires HPKE from the start.

Plain `http://` to a host other than this machine is refused on the encrypted channel. A hosted
gateway gets the same channel, inside HTTPS.

### Pinned keys

The gateway's instance key is pinned either in configuration (`malgra_instance_pubkey`) or on first
use, in `~/.wolfgang/malgra_keys.json`. That file also remembers the highest channel version each
gateway has spoken.

A gateway that later shows another key is refused as an impostor, unless it rotated its key. To
check, Wolfgang asks it for its rotation records (`GET /v1/instance-keys`). Each record is signed
with the key before it, and Wolfgang walks the records from the key it pinned.

- If the records lead to the key now shown, the rotation is followed. A pin made on first use moves
  to the new key. A pin in configuration produces a notice to update `malgra_instance_pubkey`.
- A gateway on OAA 1.3 or later can commit its key in advance to the key it will rotate to
  (`next_pubkey_sha256`, OAA spec 01 §7.4). Once per run, after the handshake verifies the key,
  Wolfgang reads the gateway's key document and pins that commitment on first use. A later rotation
  must then go to exactly the committed key, signed by the new key too. Whoever steals the current
  key therefore cannot rotate it to a key of their own. A key document that states another
  commitment for a pinned key is refused as well. While a gateway commits to nothing, nothing is
  pinned.
- Once an instance key is pinned, a handshake the gateway does not sign is refused (OAA spec 06
  §1).
- If `~/.wolfgang/malgra_keys.json` exists but cannot be read, or is damaged, Wolfgang refuses to
  connect rather than pin anew. To pin every gateway again, remove the file deliberately.

## What the gateway tells you: the header

**Why:** you see, turn by turn, what the gateway did with your request. You see counts and kinds
only, never the personal data itself.

| In the header | Meaning |
|---|---|
| `🔒 PII×2` | The gateway masked 2 pieces of personal data (for example `EMAIL`, `PHONE`) in the prompt. |
| `🏠 local` | A model the operator runs locally answered. |
| `☁ frontier` | The gateway sent the request on to a large hosted model. |
| `🛡 sbx:… profile:… tenant:…✓` | The sandbox posture the gateway verified, the governance profile and tenant it applied, and ✓ when the receipt verified. |

The gateway sends these as `OAA-PII`, `OAA-Route`, `OAA-Sandbox`, `OAA-Profile` and `OAA-Tenant`,
together with the signed `OAA-Receipt`. Wolfgang reads them on the encrypted channel and on plain
HTTPS alike, including when streaming.

### Header names

Until OAA 1.2 every header began with `X-Malgra-`. From OAA 1.3 each also has a neutral name that
begins with `OAA-`, the rest unchanged (OAA spec 00 §2.1). The two names carry the same value.

- Wolfgang reads each header under either name.
- If a response carries a header under both names with different values, someone other than the
  gateway added one of them. Wolfgang does not use that response, and the turn ends with an error
  naming the header.
- Wolfgang sends each of its own headers (the attestation, the channel session) under both names
  with the same value, so older gateways read them too.
- Wolfgang's [guard](guard.md) reads the gateway's signed request headers by the same rule.

### Refusals

**Why:** a refusal is the gateway's statement, not the model's answer. Shown as an answer, it would
read as if the model had said it, and it would stay in the conversation.

A gateway on OAA 1.3 or later can refuse a request in an ordinary answer: HTTP 200, a short text
saying why, `OAA-Blocked: <rule>` and a receipt that says `policy: block` (OAA spec 10 §7). Wolfgang
treats that exactly as it treats an HTTP 403:

- the receipt is verified and kept, as for any answer;
- the turn ends with `the gateway refused the request (rule: <rule>): <the gateway's text>`;
- nothing of it is shown as the model's text or kept in the conversation, and the request is not
  sent again.

A verified receipt that says `policy: block` is a refusal even without the header. When the header
and the signed receipt name different rules, the receipt's rule is shown and the difference is
logged.

Masking and routing are the gateway's work, so choose a gateway you trust: one you run, or a hosted
one from an operator you trust. Either way, pin its key; `--keys-url` compares it with the key the
operator publishes.

How Wolfgang decides which gateway may receive a turn you marked private (the gateway's signed
statement, `GET /v1/governance`) is part of triage; see [Guardian](guardian.md).

## Receipts and audit

**Why:** a receipt is the gateway's signed word about your request. Keeping your receipts lets you
later check the gateway's whole record against them. A ledger that was rewritten, re-signed or cut
short after a receipt was issued fails the check.

A receipt verifies only under three conditions:

- its signature checks out with the instance key: the key the handshake just verified, else the
  pinned key, else the key learnt on first use, following a proven rotation;
- it carries `route` and `policy`;
- its `request_sha256` is the hash of the request Wolfgang actually sent (OAA spec 03 §2).

Every verified receipt, of answers and of refusals alike, is kept in `~/.wolfgang/receipts.jsonl`.
The file holds no request or response content, only what the gateway signed. Wolfgang's own write
and edit tools refuse to change it.

```text
/receipts                                              kept receipts per gateway, and how many were refusals
/receipts audit ledger.jsonl --host gw.example         the whole ledger against your receipts
/receipts audit my-export.jsonl --host gw.example --tenant 42
/receipts posture attestation.json --host gw.example --ledger ledger.jsonl
```

| Option | What it does |
|---|---|
| `--host H` | Use the receipts kept for gateway `H`, and the key pinned for it (in `config.toml` or on first use). |
| `--pubkey <hex>` | Name the instance key directly. |
| `--tenant <id>` | The file is an export of all your own account's records. Each record links to the account's previous one, so a record left out is noticed, and the export must reach the head your latest receipt pins. |
| `--slice` | Any other filtered export, where gaps are expected. |
| `--rotations <file>` | The gateway's rotation records (the document of `GET /v1/instance-keys`), for an export that spans a key rotation. |
| `--ledger <file>` | `posture` only: check that a posture attestation (the gateway's signed statement of its configuration, OAA spec 02) is bound to the ledger's head and names the configuration the ledger last recorded. |

Get the ledger export from your gateway's operator or console.

### Requiring a receipt for every answer

A receipt protects only the party that holds it. If the agent kept no receipt for a request, it
cannot later show that the request is missing from the ledger.

With `malgra_require_receipt = true` on a model, Wolfgang uses an answer only if it carries a
receipt that verifies with the instance key and is bound to the request sent. Otherwise the answer
is refused before any of it is shown, on the encrypted channel and on plain HTTPS alike, and the
turn ends with an error naming the reason. The option is off by default. It needs the gateway's
instance key, pinned or learnt earlier.

A gateway on OAA 1.1 (spec 14 §1) also signs how many ledger records it holds for the request
(`records`). Wolfgang checks that count on every verified receipt:

- A refusal counted with no record is the gateway's signed word that it did not record the request.
  Wolfgang logs a warning and, with `malgra_require_receipt`, adds the problem to the refusal.
- An allowed request counted with none is flagged only when Wolfgang holds the gateway's verified
  statement that it records every allowed request (`audit.passes`). Wolfgang asks the gateway
  for that statement (`GET /v1/governance`) by itself and keeps it ten minutes. With
  `malgra_require_receipt`, such an answer is refused.
- A receipt without `records`, from an OAA 1.0 gateway, is accepted as before.

Receipts from a gateway on OAA 1.2 or later can say how the caller was identified (`caller_id`,
`caller_key`), which policy decided (`policy_hash`), which personal-data detectors ran
(`detectors`) and, for an answer, the hash of the bytes sent to the provider (`sent_sha256`).
Wolfgang checks these fields wherever they appear, with OAA's own verifier. A receipt with a
malformed one does not verify, and neither does a refusal that names bytes sent to a provider,
since a refused request sends nothing (OAA 1.4).

The gateway's signed governance statement (`GET /v1/governance`, asked with your own credential)
can name the policy that governs you: `policy.hash` for every caller, and `policy.document`, the
policy itself as the gateway applies it, for a credential allowed to read it (an administrator or
auditor of your organisation, typically: the document holds the exact phrases rules match). When
it does:

- the document must hash to the hash (`canonical_sha256`), or the statement does not verify;
- every receipt that names a `policy_hash` must name that one. A statement signed before the
  receipt may predate a change of configuration (or of the gateway), so a fresh statement is asked
  for first. Against a statement signed at or after the receipt, another policy under the same
  `config_hash` and the same gateway version (`ver`) is the finding: Wolfgang logs a warning and,
  with `malgra_require_receipt`, does not use the answer (or adds the problem to the refusal).
  Under another `config_hash` or `ver` (a gateway release may compute the hash another way), or
  when the gateway only has an older statement, the two are not compared;
- `/receipts policy` shows the hash, and the document when the gateway gives it.

A statement that names no policy changes nothing.

`/receipts audit` reports how many kept receipts the ledger backs with exactly the records they
count.

### The offline verifier

OAA's reference verifier ships with Wolfgang, unchanged, as `wolfgang/plugins/malgra/oaa_verify.py`.
It needs no gateway and no network. Use it to check evidence on any machine, or to give it to an
auditor:

```bash
python -m wolfgang.plugins.malgra.oaa_verify <command> …
```

| Command | Checks |
|---|---|
| `ledger FILE [--pubkey HEX] [--allow-gaps \| --tenant ID] [--rotations FILE]` | A ledger or a tenant's slice: hash chain, signatures, deletions, rotations. |
| `audit FILE --receipts FILE --pubkey HEX [...]` | A ledger against receipts, one per line. |
| `witnessed FILE --cosignatures FILE --pubkey HEX --witness NAME=HEX [...]` | A ledger against checkpoints cosigned by witnesses you trust (OAA 1.1). |
| `keys FILE [--pubkey HEX] [--operator FILE] [--instance ID]` | A gateway's key rotations from the key you pinned; with `--operator`, against the operator's published key document (saved to a file). |
| `receipt '<v1.…>' --pubkey HEX` | One receipt. |
| `attestation FILE --pubkey HEX [--ledger FILE]` | A posture attestation. |
| `statement FILE --pubkey HEX [--now T]` | A governance statement. |
| `voucher '<sbx1.…>' --launcher ID=HEX` | A sandbox voucher. |
| `request-attestation TOKEN (--key PEM \| --hmac-secret S) (--body FILE \| --tool NAME --args FILE)` | A request attestation against its body or tool call. |
| `pack FILE --pubkey HEX [--tenant ID] [--ledger FILE]` | A sealed evidence pack. |

To turn your kept receipts into the one-per-line file that `audit` takes:

```bash
python -c "import json,sys; [print(json.loads(l)['receipt']) for l in open(sys.argv[1])]" \
  ~/.wolfgang/receipts.jsonl > receipts.txt
```

Exit code 0 means verified, 1 means a check failed (the reason is printed), and 2 means an input
could not be read.

## SMCP: tools from a gateway

**Why:** a gateway, or any server, can offer tools over
[SMCP](https://github.com/KellerKev/smcp): authenticated, encrypted tool calls between agents,
tools and other agents. Unlike plain MCP, every message is encrypted and bound to a session, and
the server proves who it is. Wolfgang has its own SMCP client, so this needs no setup beyond adding
the server. MCP and SMCP in general are covered in [the harness](harness.md#mcp-and-smcp-tools).

```text
# SMCP 4.0: server_key is the gateway's instance key; api_key is an agent key the gateway issued
/smcp add gateway wss://gateway.example:8767 server_key=<64 hex> api_key=<agent key>
# version 3 (one shared secret for the whole deployment):
/smcp add gateway ws://localhost:8767 secret_key=<the gateway's SMCP secret> api_key=<agent key>
/smcp list            → configured servers
/smcp health          → gateway: ok (3 tools)
/smcp tools gateway   → smcp__gateway__calculator · …
/smcp rm gateway
```

Tools reach the model as `smcp__<server>__<tool>`. Each call needs your approval like any external
tool. The servers live in `~/.wolfgang/extensions/smcp.json`, separate from MCP.

`/smcp add <name> <url> [api_key] [mode]` accepts these `key=value` settings:

| Key | What it does |
|---|---|
| `api_key` | The agent key the server issued. |
| `server_key` | SMCP 4.0: the server's identity key (64 hex); for a gateway, its instance key. Several keys may be given, separated by commas, while a rotation is prepared. |
| `keys_url` | SMCP 4.0: where the server's key document is. Default: `/v1/instance-keys` on the same host. |
| `secret_key` | Version 3: the deployment's shared secret. |
| `kdf_salt` | Version 3: the deployment's key-derivation salt; it must match the server's. |
| `token` | An access token presented in place of `api_key`. |
| `message_ttl` | The longest age, in seconds, of a server message Wolfgang accepts (default 120). |
| `node_id` | Wolfgang's id at the server and in federation (default `wolfgang`). |
| `smcp_path` | Use an external SMCP client checkout instead of the built-in client. It runs with the agent's privileges. |
| `jwt_secret`, `mode` | Accepted and stored. Wolfgang's built-in client does not use them. |

In `smcp.json`, `api_key`, `secret_key`, `jwt_secret` and `token` may be written as `env:VAR` to
read an environment variable, and any value may be a `${secret:NAME}` reference. A server entry
may also carry an `xaa` block.

Plain `ws://` to a host other than this machine is refused. Use `wss://`. If you must use `ws://`
on a trusted network, set `WOLFGANG_ALLOW_PLAINTEXT_WS=1`.

**SMCP 4.0** (OAA spec 08 profile version 2) replaces the shared secret with each party's own key:

- **The server's key:**
  - the server signs the handshake with its identity key, and Wolfgang accepts no other key from
    it;
  - each session gets its own keys from an X25519 exchange, and every message is bound to its
    place in the session.
- **Version choice:**
  - Wolfgang chooses 4.0 when `server_key` is set, when it has spoken 4.0 with that server before
    (the key it learnt then is pinned in `~/.wolfgang/smcp_server_keys.json`), or when no
    `secret_key` is configured (the first key is then pinned, with a warning);
  - once a key is pinned, version 3 is not spoken with that server again.
- **Key rotation:**
  - a server that later shows another key is followed only along its signed rotation records (OAA
    spec 01 §7), read from `keys_url` or from `/v1/instance-keys` on the same host;
  - a key pinned on first use moves to the new key, and a configured `server_key` gets a notice to
    update it;
  - anything else is refused as an impostor.
- **Your own key:**
  - Wolfgang proves its own key, kept in `~/.wolfgang/smcp_identity.key` and made on first use;
  - registered at the server as the agent's client key, it is enough to sign in without an
    `api_key`;
  - print it with
    `python -c "from wolfgang.plugins.smcp_native import identity_public_key as k; print(k())"`.

**Version 3**, for servers that do not speak 4.0 yet: messages are encrypted with Fernet under a
key derived from the shared secret and signed with an HMAC in both directions. The server proves
it holds the secret by echoing Wolfgang's nonce. Server messages older than `message_ttl`, or seen
before, are refused.

```text
SMCP version 3:
Wolfgang ── handshake { nonce } ───────▶ server  (ws://…:8767)
         ◀─ handshake { echo nonce } ───          ← signed, echoes the nonce
         ── auth { api_key }  (Fernet) ─▶          → issues a session token
         ── capability_discovery ───────▶          → { calculator, reverse_string, … }
         ── tool_invoke { token, args } ▶          → { result }   (every message HMAC-signed both ways)
```

**Federation (Python API).** `SMCPClient.federated_forward` forwards a task to a downstream node
(SMCP spec §6). Each forward carries a signed delegation chain: `scope={"permissions": [...],
"tools": [...]}` and `ttl=` hand the next node no more than it needs, and every later hop can only
narrow it further.

A long task can report back (SMCP spec §9):

1. Pass `inbox=client.federation_inbox(hmac_secret=...)` to send a reply ticket.
2. Fetch the worker's signed results with `federated_poll_results(target, ticket, inbox, wait=...)`.

The results are numbered: `accepted`, `running`, `done` or `failed`. Each is checked against the
ticket, the task and the worker's key before it is accepted; the check uses PS256 when the peer's
key is pinned with `peer_keys`. None of the results runs anything.
