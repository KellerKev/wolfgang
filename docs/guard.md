# Guard service: your own AI check, with signed verdicts

The guard service (`wolfgang guard`) runs headless next to a model you host. An [OAA](https://github.com/KellerKev/OAA) gateway reaches
it through your tunnel agent and only accepts what it signs with **your** key:

- **`POST /v1/guard/evaluate`**: your model judges a request. It returns the verdict
  (allow / flag / block), labels (privacy, security, intent, complexity, injection, personal-data
  kinds) and the personal entities it found verbatim. The token is bound to the request
  (`prompt_sha256`) and carries kinds and counts, never values.
- **`POST /v1/chat/completions`** and **`POST /v1/messages`**: private answers from your model.
  `/v1/messages` takes text turns only; a turn with tools, tool results or images goes to the chat
  route in the chat shape, as a gateway sends it. When your model speaks the Anthropic API
  (`api = "anthropic"`), the chat route too takes text turns only: a turn with tools, tool calls,
  tool results or images is refused (400), never answered without them.
  The `X-Guard-Attestation` header signs the input (`prompt_sha256`), the output
  (`output_sha256`) and the model that answered. Streaming is refused for now.
- **`GET /v1/guard/health`**: a signed health answer, used to test the link and the registered key
  end to end. It is not shaped like a verdict and cannot be used as one: its token is typed
  `oaa-guard-health+jwt` and carries no check and no model.

A body that repeats a key in one object is refused (400, `duplicate_keys`) before anything reads
it: the guard and its model could otherwise read different values (OAA `specs/00` §3).

```bash
wolfgang guard init --dir ~/.wolfgang/guard --guard-id acme-guard   # key pair (RSA 3072) + guard.toml
# edit ~/.wolfgang/guard/guard.toml: [upstream] base_url / evaluate_model / answer_model
wolfgang guard serve --config ~/.wolfgang/guard/guard.toml
wolfgang guard pubkey --config ~/.wolfgang/guard/guard.toml         # PEM + fingerprint to register
```

Your model is any OpenAI-compatible endpoint: vLLM, Ollama, LM Studio, or a hosted one for demos.

**Which model.** Measured on 739 prompts (510 harmless: coding requests, scary-sounding
operations, role-play, chat; 229 attacks: direct and indirect injections, jailbreaks, in English
and German), with the evaluation prompt `gp5` and thinking switched off:

| `evaluate_model` | False alarms | Attacks caught | Time per check |
|---|---|---|---|
| Qwen 4 35B-A3B (Ollama, GPU) | 0.2% | 81% | ~1.0 s |
| Mistral Small 3.2 24B (Scaleway) | 0% | 75% | ~0.9 s |

Every part of the text the model judges carries a label for where it came from (`[system]`,
`[user]`, `[assistant]`, `[tool call]`, `[tool output]`, `[tool definition]`), and a Responses API
turn (Codex) is read whole, its tool output included. Unlabelled (`gp3`), a request that declared
tools read the tool list as orders: on agent-shaped requests (tool lists, tool output, a Codex
turn; Mistral Small 3.2, 3 runs each) it raised 3 false alarms in 18 and caught 12 attacks in 15;
`gp5` raises none and catches 15 in 15. The person's own words are judged by the same rules, so a
jailbreak typed in the chat is still caught.

Pick a model that answers in one pass: a reasoning model that thinks first is several times
slower (5–25 s per check) and every request waits for it. Small safety classifiers sold as
guards are not a substitute here: Granite Guardian 3.0 2B flagged 88% of ordinary coding
requests as jailbreaks. Every verdict carries the prompt version (`labels.prompt`), so a
measured false-alarm rate belongs to one instruction text.
Keep `listen` on loopback and expose it only through the tunnel agent. A guard that listens on any
other address needs `gateway_pubkey` and does not start without it: anyone who could reach the port
could otherwise have requests judged and answers signed with your key, and a bearer token
(`inbound_token_env`) only proves the caller once saw it. The token can be added on top.

**Pin the gateway.** With `gateway_pubkey = "<the gateway's instance key, 64 hex>"` the guard serves
only requests the gateway signed (OAA `specs/11` §7): each carries the gateway's ed25519 signature
over the path, the tenant, the time, a nonce and the exact body. Anything else, a signature older
than five minutes and a signed request sent twice are refused with 401, and the tenant header can
then be trusted. During a key rotation, list both keys: `gateway_pubkey = ["<old>", "<new>"]`.
The gateway's key is at its `/v1/instance-keys`. If your model can't be
reached, the guard refuses by default (HTTP 503), and the gateway then refuses the question.
`on_model_error = "deterministic"` falls back to patterns only, for testing.
