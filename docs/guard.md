# Guard service: your own AI check, with signed verdicts

**Why:** an [OAA](https://github.com/KellerKev/OAA) gateway can have each request judged, and
private requests answered, by a model **you** choose and control, instead of one the gateway's
operator picks. Every verdict and every answer is signed with **your** key, so the gateway, and
later an auditor, can tell that your check really ran and what it said.

The guard service (`wolfgang guard`) is a small headless server. It runs next to the model you
choose. That model can be one you host (vLLM, Ollama, LM Studio, llama.cpp) or a cloud provider's
model under your own account (OpenAI, Anthropic, Mistral, Scaleway or any OpenAI-compatible API).

The gateway reaches the guard through a **tunnel agent**: a small connector from the gateway's
operator that you run next to the guard. It opens an outgoing connection to the gateway, so the
guard needs no open inbound port (OAA spec 09).

## Set it up

1. **Make the key pair and a starting configuration:**

   ```bash
   wolfgang guard init --dir ~/.wolfgang/guard --guard-id acme-guard
   ```

   | Option | Default | What it does |
   |---|---|---|
   | `--dir DIR` | `~/.wolfgang/guard` | Where `guard_key.pem` (RSA 3072, readable by you only), `guard_public.pem` and `guard.toml` go. |
   | `--guard-id ID` | `my-guard` | The id the gateway knows the guard by: the `sub` of every token. |

   `init` never replaces an existing key, because replacing it would break the registration; remove
   the key yourself to make a new one. An existing `guard.toml` is kept.

2. **Edit `guard.toml`.** At minimum, set:
   - `[upstream]`: your model's `base_url`, `api` and, for a cloud provider, `api_key_env`;
   - the two model names, `evaluate_model` and `answer_model`;
   - `audience`, to what the gateway's operator gives you;
   - `gateway_pubkey`, to the gateway's instance key.

   All keys are listed [below](#configuration).
3. **Register the public key** with the gateway's control plane:

   ```bash
   wolfgang guard pubkey --config ~/.wolfgang/guard/guard.toml   # PEM on stdout, fingerprint on stderr
   ```

4. **Start it:**

   ```bash
   wolfgang guard serve --config ~/.wolfgang/guard/guard.toml
   ```

5. **Connect the tunnel agent** as the gateway's operator describes. Leave `listen` on loopback.

## Keep it reachable only by the gateway

- **Listen on loopback.** With `listen` on `127.0.0.1`, `localhost` or `::1`, only local processes
  can reach the guard, and the tunnel agent carries the gateway's requests to it.
- **Other addresses need `gateway_pubkey`.** A guard that listens on any other address does not
  start without it. Otherwise anyone who could reach the port could have requests judged and
  answers signed with your key.
- **A bearer token is not enough on its own.** A token (`inbound_token_env`) only proves that the
  caller once saw it. You can add one on top of `gateway_pubkey`.

**Pin the gateway.** With `gateway_pubkey = "<the gateway's instance key, 64 hex>"`, the guard
serves a `POST` request only if the gateway signed it (OAA spec 11 §7). The signature is ed25519
and covers the path, the tenant, the time, a nonce and the exact body. These are refused with 401:

- anything unsigned;
- a signature more than five minutes old;
- a signed request sent a second time;
- a request signed before the guard started.

The tenant header can then be trusted. During a key rotation, list both keys:
`gateway_pubkey = ["<old>", "<new>"]`. The gateway publishes its key at `/v1/instance-keys`.

`GET /v1/guard/health` is not covered by that check: it answers any caller that reaches the port.
Its token carries no verdict (see below).

## What it serves

- **`POST /v1/guard/evaluate`**: your model judges a request. Send `{"request": <the inference
  request body>}`.
  - The answer is `{verdict, labels, pii, attestation}`. The `verdict` is `allow`, `flag` or
    `block`.
  - `labels` holds `privacy`, `private`, `security`, `intent`, `complexity`, `injection`,
    `pii_kinds`, `pii_count`, `model_checked` and `prompt` (the prompt version).
  - `pii` lists the personal data found, **verbatim**: the gateway needs it to mask.
  - The signed `attestation` token is bound to the request (`prompt_sha256`) and carries only kinds
    and counts, never the values.
- **`POST /v1/chat/completions`** and **`POST /v1/messages`**: private answers from your model.
  - The `X-Guard-Attestation` header signs the input (`prompt_sha256`), the output
    (`output_sha256`) and the model that answered.
  - `/v1/messages` takes text turns only. A turn with tools, tool results or images goes to the
    chat route in the chat shape, as a gateway sends it.
  - When your model speaks the Anthropic API (`api = "anthropic"`), the chat route also takes text
    turns only. A turn with tools, tool calls, tool results or images is refused (400), never
    answered without them.
  - Streaming is refused for now.
- **`GET /v1/guard/health`**: a signed health answer, used to test the link and the registered key
  end to end. It cannot be used as a verdict: its token is typed `oaa-guard-health+jwt` and carries
  no check and no answering model.

A body that repeats a key in one object is refused (400, `duplicate_keys`) before anything reads
it. Otherwise the guard and its model could read different values (OAA spec 00 §3). Long requests
are judged in windows of `max_chars` characters, up to `max_chunks` windows. A request that is
longer still is refused (413).

**If your model fails:**

- `/v1/guard/evaluate` refuses by default (HTTP 503), and the gateway then refuses the question.
  With `on_model_error = "deterministic"`, it falls back to pattern checks only
  (`labels.model_checked = false`), which is meant for testing.
- The answer routes always fail when the model fails: 503 when it cannot be reached or reports a
  server error, 502 otherwise.

The guard never logs request or response text.

## Configuration

`guard.toml`. Secrets are never written in the file; they come from environment variables.

| Key | Default | What it does |
|---|---|---|
| `guard_id` | (required) | The guard's id, the `sub` of its tokens. |
| `key_file` | (required) | The private key, PEM. |
| `audience` | none | The audience list the gateway checks. The first entry becomes each token's `aud`. |
| `listen` | `"127.0.0.1:8790"` | Address and port. |
| `gateway_pubkey` | none | The gateway's instance key, or a list during a rotation. |
| `inbound_token_env` | none | Name of an environment variable. When set, every request must carry `Authorization: Bearer <its value>`. |
| `private_threshold` | `"confidential"` | `public`, `internal`, `confidential` or `restricted`: from this privacy level up, `labels.private` is true. |
| `on_model_error` | `"refuse"` | `refuse` (503) or `deterministic` (patterns only), for `/v1/guard/evaluate`. |
| `max_chars` | `12000` | The most text one model call judges. |
| `max_chunks` | `6` | The most windows for one request. |
| `tenants_file` | none | For operators running one guard for many accounts: a JSON file giving each account its own model and key. A named account without an entry is refused. |
| `[upstream] api` | `"openai"` | `openai` (`<base_url>/chat/completions`) or `anthropic` (`<base_url>/messages`). |
| `[upstream] base_url` | (required) | Including the version path, for example `http://127.0.0.1:11434/v1`, `https://api.openai.com/v1` or `https://api.anthropic.com/v1`. |
| `[upstream] api_key_env` | none | Name of the environment variable that holds the provider's API key. |
| `[upstream] evaluate_model` | (required) | The model that judges requests. |
| `[upstream] answer_model` | (required) | The model that answers private requests. |
| `[upstream] timeout_s` | `30` | Seconds to wait for the model. |

Example with a cloud model:

```toml
guard_id = "acme-guard"
audience = ["gateway.example.com"]
key_file = "~/.wolfgang/guard/guard_key.pem"
gateway_pubkey = "<64 hex>"

[upstream]
api = "openai"
base_url = "https://api.mistral.ai/v1"
api_key_env = "GUARD_UPSTREAM_KEY"          # export GUARD_UPSTREAM_KEY=… before guard serve
evaluate_model = "mistral-small-latest"
answer_model = "mistral-small-latest"
```

## Which model

Pick a model that answers in one pass. A reasoning model that thinks first is several times slower
(5–25 s per check), and every request waits for it.

Small safety classifiers sold as guards are no substitute: Granite Guardian 3.0 2B flagged 88% of
ordinary coding requests as jailbreaks.

Measured on 739 prompts: 510 harmless (coding requests, scary-sounding operations, role-play, chat)
and 229 attacks (direct and indirect injections, jailbreaks, in English and German). The guard's
own evaluation prompt was version `gp5`, with thinking switched off:

| `evaluate_model` | False alarms | Attacks caught | Time per check |
|---|---|---|---|
| Qwen 4 35B-A3B (Ollama, GPU) | 0.2% | 81% | ~1.0 s |
| Mistral Small 3.2 24B (Scaleway) | 0% | 75% | ~0.9 s |

`gp5` is the version of the instruction text the guard gives its model. Every verdict carries it
(`labels.prompt`), so a measured false-alarm rate belongs to one instruction text.

- **Labels.** In `gp5`, every part of the text the model judges carries a label for where it came
  from: `[system]`, `[user]`, `[assistant]`, `[tool call]`, `[tool output]` or
  `[tool definition]`. A Responses API turn (Codex) is read whole, its tool output included.
- **The difference labels make.** These figures are for agent-shaped requests (tool lists, tool
  output, a Codex turn), with Mistral Small 3.2 and 3 runs each:
  - the unlabelled version, `gp3`, read a declared tool list as orders, raising 3 false alarms in 18
    and catching 12 attacks in 15;
  - `gp5` raises none and catches 15 in 15.
- **Your own words.** The person's own words are judged by the same rules, so a jailbreak typed
  into the chat is still caught.
