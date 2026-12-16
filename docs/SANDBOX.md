# Sandbox, hooks, and secrets

Three layers around the agent: user-configurable **hooks** (policy you write), a **podman
sandbox launcher** (isolation the agent cannot undo), and an encrypted **secret store**
(credentials that never sit in plaintext configuration). The launcher signs a voucher that
travels in every attestation, so an [OAA](https://github.com/KellerKev/OAA) gateway can refuse agents that are not sandboxed to its
policy.

> **Preview.** The podman sandbox is a preview: profiles, the launcher's command line and the
> voucher's optional fields may still change. It has been run end to end on rootless podman 4.9;
> other podman versions and hosts are untested.

## User hooks

Declare shell hooks in `~/.wolfgang/config.toml`. Events: `pre_tool` (can deny/modify),
`post_tool` (observes the final result), `session_start`, `session_end`,
`user_prompt_submit` (can rewrite the prompt).

```toml
[[hooks.pre_tool]]
matcher = "bash"                 # exact tool name | "*" | "re:^(write|edit)$"
command = "python ~/.wolfgang/hooks/guard_bash.py"
timeout = 30                     # seconds, capped at 120
```

The hook receives JSON on stdin: `{event, session_id, cwd, sandbox, tool_name, tool_args,
tool_result_excerpt, prompt}`. Protocol (Claude-Code-compatible):

- **exit 0** — allow. JSON on stdout overrides: `{"decision":"deny","reason":"…"}` or
  `{"decision":"modify","args":{…}}` (`"prompt"` for user_prompt_submit).
- **exit 2** — deny; stderr becomes the reason shown to the model.
- **anything else / timeout** — logged and treated as allow, so that a broken hook does not stop
  the agent. Hooks are policy you write, not a security boundary.

Pre-tool hooks run **before** the approval prompt — they can deny or modify, never auto-approve.
Hooks are cached at first use; only a human `/hooks reload` re-reads them (and in the sandbox,
config is mounted read-only, so the agent can't rewrite its own hooks at all). `/hooks` lists them.

## Secrets

```
wolfgang secrets set ANTHROPIC_API_KEY     # value via prompt or stdin
wolfgang secrets import                    # migrate plaintext keys out of config.toml
```

Encrypted store at `~/.wolfgang/secrets/store.enc` (Fernet, scrypt-derived from a master
passphrase; `WOLFGANG_SECRETS_PASSPHRASE` env or `WOLFGANG_SECRETS_KEY_FILE` for headless; with
neither, a keyfile at `~/.config/wolfgang/secrets.key` is used when it exists and opens the store).
Reference secrets anywhere in `config.toml` / `extensions/mcp.json` / `extensions/smcp.json`:

```toml
api_key = "${secret:ANTHROPIC_API_KEY}"
```

Resolution is env-first, then the store — which is exactly how podman-injected secrets satisfy
references inside the sandbox without the store ever entering the container. `/secrets` in-session.

## Podman sandbox

```
wolfgang sandbox init          # wizard → saves a profile or reusable template
wolfgang sandbox run dev       # launch wolfgang inside the sandbox
# scripted: pipe a prompt in; stdin without a TTY implies --no-interactive
echo "summarise /work" | wolfgang sandbox run dev --no-interactive -- --no-tui -m <model>
# the voucher names the agent the model signs as (its jwt_sub); override with --agent <id>
wolfgang sandbox list | show dev | build | keygen
```

Profiles live in `~/.wolfgang/sandboxes/*.toml`:

```toml
name = "dev"
template = false                 # true => instantiate per-run with --project PATH
project = "/path/to/project"     # mounted read-write at /work

[network]
mode = "none"                    # none (air-gapped) | proxy (egress allowlist) | open
egress_allow = ["api.anthropic.com"]   # proxy mode: CONNECT proxy + internal network
publish = ["8000:8000"]          # ingress port publishing

[filesystem]
mounts_ro = ["~/reference-data"]
mounts_rw = []

[tools]
disabled = ["web_search"]        # hidden from schemas AND hard-blocked in the executor
force_bypass_off = true          # /bypass and --yolo are refused inside the sandbox

[secrets]
inject = ["ANTHROPIC_API_KEY"]   # podman secrets → env vars; never in image or config

[limits]
memory = "4g"
cpus = 2.0
pids = 512
```

What the container gets: `--read-only` rootfs, `--cap-drop ALL`, `--no-new-privileges`,
config/hooks/system-prompt (`~/.wolfgang/system_prompt.md` overrides `wolfgang/prompts/system.md`)
mounted **read-only** — the agent cannot alter its own config, hooks, or prompt. Writable:
the project dir and a per-profile state dir (`~/.wolfgang/sandbox-state/<profile>/`).
Detection: `WOLFGANG_SANDBOX` env + a read-only marker at `/etc/wolfgang/sandbox.json`
(the marker wins on conflict). `/sandbox` shows posture in-session.

Proxy mode: Wolfgang joins an `--internal` network with no external route; a proxy container
bridges to the internet enforcing `egress_allow` (ALLOW/DENY lines in `podman logs
wolfgang-proxy-<profile>`). Non-HTTP egress and direct DNS are dead regardless of proxy cooperation.

## What a gateway can enforce

The launcher holds an ed25519 key (`~/.wolfgang/sandbox_launcher.key`) that is **never mounted
into the container** and mints a signed voucher per session. Wolfgang forwards it inside the
`X-Malgra-Attestation` `env.sandbox` claim; a compromised in-container agent can only tell the
truth about its cage or send nothing.

### The sandbox key and the image

A voucher alone says that a container was started. Two further statements tie requests to it
(OAA `specs/05` §3):

- **Sandbox key.** For every run the launcher creates a fresh ed25519 key pair. The public key
  goes into the voucher (`cnf`); the private key is mounted read-only at
  `/etc/wolfgang/sandbox-key`. Wolfgang loads it once at start, keeps it in memory only, and signs
  a proof into every attestation over that attestation's id, its request hash and its tool calls.
  A gateway accepts the voucher only together with such a proof, so a voucher and an agent key
  copied out of the container are not enough to attest from outside it.
- **Image.** The voucher states the digest of the image that was started, and the container is
  started from exactly that image (by id). `sandbox run` prints the digest.

**Lifetime and hash.** A voucher is valid for 15 minutes, and the launcher issues a new one every
5 minutes while the container runs, writing it over the mounted file; once the container ends it
vouches for it no more (OAA `specs/05` §3). Its `config_hash` is the hash of the posture it states,
`canonical_sha256` of `profile`, `network_mode`, `egress`, `ingress` and `readonly` (§1), so a
gateway can recompute it from the voucher; `sandbox show` prints the same value.

How the key is kept inside: as soon as Wolfgang holds the key it tells the launcher, which empties
the key file; from then on the key exists only in Wolfgang's memory, and Wolfgang marks its
process as not dumpable, so a command the agent runs can neither read the file nor Wolfgang's
memory. Every run has its own voucher and key, in a directory the launcher removes when the
container ends. Wolfgang's file tools refuse the key path in any case.

What this does not cover: code running inside the Wolfgang process itself (a plugin, a hook) can
use the key while the container lives; and the launcher's host handles the key and is trusted
with it, as it is with the launcher key.

```
wolfgang sandbox keygen        # prints the launcher's public key, to register with the gateway
```

Register the launcher's public key with the gateway under its launcher id. What the gateway then
requires is its own policy; OAA `specs/05` §5 names what it may require and the code for each
refusal:

| The gateway may require | Refusal code |
|---|---|
| a sandbox at all | `sandbox_missing` |
| a valid voucher from a registered launcher, for this agent | `sandbox_invalid`, `sandbox_agent_mismatch` |
| certain network modes (for example `none` and `proxy`) | `sandbox_network_mode` |
| egress only to hosts on its own allowlist | `sandbox_egress` |
| read-only configuration | `sandbox_readonly` |
| a sandbox key, and so a proof on every request | `sandbox_unbound`, `sandbox_proof_invalid` |
| only listed images (the digest `sandbox run` prints) | `sandbox_image` |

The verified posture appears in the `X-Malgra-Sandbox` response header and in the signed receipt's
`sandbox` field (`"dev@abc123def456"` or `"none"`). See OAA `specs/05-sandbox-vouchers.md` for the
full trust model.
