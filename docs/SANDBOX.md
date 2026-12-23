# Sandbox, hooks and secrets

Three layers around the agent:

- **hooks**: policy you write, run before and after tools;
- **the podman sandbox**: isolation the agent cannot undo;
- **the encrypted secret store**: credentials that never sit in plain text in configuration.

All three work the same whichever model you use: local, self-hosted, a cloud provider or an
[OAA](https://github.com/KellerKev/OAA) gateway. When the model is an OAA gateway, the sandbox
launcher's signed voucher also travels with every request, so the gateway can refuse agents that
are not sandboxed to its policy.

> **Preview.** The podman sandbox is a preview: profiles, the launcher's command line and the
> voucher's optional fields may still change. It has been run end to end on rootless podman 4.9;
> other podman versions and hosts are untested.

## User hooks

**Why:** enforce your own rules on what the agent does, for example forbidding `rm -rf` or
rewriting a prompt, with any script you like.

Declare shell hooks in `~/.wolfgang/config.toml`:

| Event | When it runs | What it can do |
|---|---|---|
| `pre_tool` | Before a tool call | Deny or modify the call. |
| `post_tool` | After a tool call | Observe the final result. |
| `session_start` | When a session starts | Observe. |
| `session_end` | When a session ends | Observe. |
| `user_prompt_submit` | When you send a prompt | Rewrite the prompt. |

```toml
[[hooks.pre_tool]]
matcher = "bash"                 # exact tool name | "*" | "re:^(write|edit)$"
command = "python ~/.wolfgang/hooks/guard_bash.py"
timeout = 30                     # seconds (default 30), capped at 120
```

The hook receives JSON on stdin: `{event, session_id, cwd, sandbox, tool_name, tool_args,
tool_result_excerpt, prompt}`. The protocol is compatible with Claude Code's:

- **exit 0**: allow. JSON on stdout overrides this: `{"decision":"deny","reason":"…"}` or
  `{"decision":"modify","args":{…}}` (`"prompt"` for `user_prompt_submit`).
- **exit 2**: deny. stderr becomes the reason shown to the model.
- **anything else, or a timeout**: logged and treated as allow, so that a broken hook does not stop
  the agent. Hooks are policy you write, not a security boundary.

Pre-tool hooks run **before** the approval prompt. They can deny or modify a call, never approve
it. Hooks are read once, at first use. Only `/hooks reload`, typed by you, reads them again, and in
the sandbox the configuration is mounted read-only, so the agent cannot rewrite its own hooks at
all. `/hooks` lists them.

## Secrets

**Why:** API keys and channel secrets stay out of `config.toml`, out of your shell history and out
of the sandbox image. Configuration only holds references to them.

| Command | What it does |
|---|---|
| `wolfgang secrets set NAME` | Store a secret. The value is read from a prompt, or from stdin when stdin is not a terminal. |
| `wolfgang secrets get NAME` | Print a secret's value. |
| `wolfgang secrets list` | List the stored names, not the values. |
| `wolfgang secrets rm NAME` | Remove a secret. |
| `wolfgang secrets import` | Move plain-text keys out of `config.toml` into the store (see below). |

Reference a secret anywhere in `config.toml`, `extensions/mcp.json` or `extensions/smcp.json`:

```toml
api_key = "${secret:OPENAI_API_KEY}"
```

A reference is looked up in the environment first, then in the store. So
`export OPENAI_API_KEY=…` works with no store at all. It is also how secrets reach the sandbox: the
launcher hands them to the container as environment variables, and the store never enters the
container.

In a session, `/secrets list`, `/secrets get NAME` (masked), `/secrets set NAME VALUE` and
`/secrets rm NAME` do the same. Prefer `wolfgang secrets set`, because a value typed into a
session stays in its transcript.

**The store.** It is `~/.wolfgang/secrets/store.enc`, encrypted with Fernet. The key comes from one
of these, in this order:

1. `WOLFGANG_SECRETS_KEY_FILE`: a file holding a Fernet key.
2. `WOLFGANG_SECRETS_PASSPHRASE`: a passphrase, from which the key is derived with scrypt.
3. The keyfile `$XDG_CONFIG_HOME/wolfgang/secrets.key` (default `~/.config/wolfgang/secrets.key`),
   when it exists and opens the store. Keeping it outside `~/.wolfgang` means a copy of that
   folder alone does not carry the key.
4. A passphrase prompt. The terminal UI never prompts once it is running: it unlocks the store at
   start, if needed.

A store made with a passphrase does not open with a keyfile, and the reverse is also true.

**Set up a keyfile** (for scripts, CI, or a machine that should not ask). Do this before the first
`wolfgang secrets set`:

```bash
mkdir -p ~/.config/wolfgang
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())" \
  > ~/.config/wolfgang/secrets.key
chmod 600 ~/.config/wolfgang/secrets.key
wolfgang secrets set OPENAI_API_KEY
```

**`wolfgang secrets import`** works as follows:

- It looks for plain-text values in `config.toml` whose key contains `api_key`, `apikey`,
  `api-key`, `secret`, `token`, `password` or `bearer`.
- It shows what it found, for example `custom_models.0.api_key -> ${secret:CUSTOM_MODELS_0_API_KEY}`,
  and asks before changing anything.
- It then moves the values into the store, rewrites `config.toml` with references, and keeps a
  copy of the old file as `config.toml.bak`.
- `extensions/mcp.json` and `extensions/smcp.json` are not scanned.

Shell commands the agent runs never see Wolfgang's own secrets in their environment (see the
[configuration reference](reference.md#harness)).

## Podman sandbox

**Why:** the agent runs in a container that you configure and it cannot change:

- it can write only to your project;
- it reaches only the network hosts you allow;
- it cannot alter its own configuration, hooks or prompt;
- it cannot switch off its approvals.

### Prerequisites

- **Rootless podman.** Version 4.5 or later is recommended: older versions pass injected secrets as
  plain `-e` variables, which `podman inspect` shows (see `[secrets]` below).
  - macOS: `brew install podman && podman machine init && podman machine start`. Containers run in
    a Linux VM there, and it must be running.
  - Linux: see <https://podman.io/docs/installation>.
- **The image.** The first `wolfgang sandbox run` builds the image `localhost/wolfgang:<version>`.
  This is a one-time step that takes a few minutes. After a Wolfgang update, the next run builds
  the new version's image.

### Commands

```bash
wolfgang sandbox init                 # wizard: creates a profile or a reusable template
wolfgang sandbox run dev              # start Wolfgang inside the sandbox "dev"
echo "summarise /work" | wolfgang sandbox run dev -- --no-tui -m my-model   # scripted
```

| Command | Options | What it does |
|---|---|---|
| `init` | | A wizard that creates a profile, or a template you bind to a project per run. |
| `run [PROFILE]` | | Start Wolfgang in the sandbox. `PROFILE` defaults to `default`. |
| | `--project PATH` | The project to mount. Required for a template; for a concrete profile, it replaces the profile's project for this run. |
| | `--image IMG` | Another image. Default `localhost/wolfgang:<version>`. |
| | `--agent ID` | The agent id the voucher is issued for (see [The voucher](#the-voucher-what-a-gateway-can-check)). |
| | `--no-interactive` | No terminal; stdin is piped through. Implied when stdin is not a terminal. |
| | `-- ARGS…` | Everything after `--` goes to Wolfgang inside, for example `--no-tui -m <model>`. |
| `build` | `--image IMG` | Build or rebuild the image. |
| `list` | | List profiles and templates with their network mode. Invalid ones are flagged with the reason. |
| `show PROFILE` | | Print the profile merged with defaults and checked, plus its `profile_sha256` (the voucher's `config_hash`). |
| `keygen` | | Print the launcher's public key and how to register it with an OAA gateway. |

In a session, `/sandbox` shows the profile, the network mode, the hash, the read-only state and
whether a voucher is mounted.

### Profiles

Profiles live in `~/.wolfgang/sandboxes/<name>.toml`. This one lets the agent reach two hosted
model APIs and nothing else:

```toml
name = "dev"
template = false                 # true: bind a project per run with --project PATH
project = "/path/to/project"     # mounted read-write at /work

[network]
mode = "proxy"
egress_allow = ["api.openai.com", "api.anthropic.com"]

[tools]
disabled = ["web_search"]

[secrets]
inject = ["OPENAI_API_KEY", "ANTHROPIC_API_KEY"]

[limits]
memory = "4g"
```

| Key | Default | What it does |
|---|---|---|
| `name` | the file name | Letters, digits, `-` and `_`. |
| `template` | `false` | `true`: no fixed project; pass `--project` on every run. |
| `project` | | The project directory, mounted read-write. Required unless `template = true`. |
| `network.mode` | `"none"` | `none`, `proxy` or `open` (see below). |
| `network.egress_allow` | `[]` | `proxy` mode only: the hosts the agent may reach. |
| `network.publish` | `[]` | Ports to publish, `"host:container"` or `"port"`. The wizard asks for them only in `proxy` and `open` mode. |
| `network.proxy_impl` | `"bundled"` | The egress proxy. The bundled proxy is the only implementation. |
| `filesystem.mounts_ro` | `[]` | Extra host paths mounted read-only, at the same path. |
| `filesystem.mounts_rw` | `[]` | Extra host paths mounted read-write, at the same path. |
| `filesystem.workdir` | `"/work"` | Where the project is mounted inside, and the working directory. |
| `tools.disabled` | `[]` | Tools hidden from the model and refused if called anyway. |
| `tools.force_bypass_off` | `true` | `/bypass` and `--yolo` are refused inside the sandbox. |
| `secrets.inject` | `[]` | Secret names handed to the container as environment variables of the same name. Because they become variable names, only ASCII letters, digits and `_` (not starting with a digit); `${secret:NAME}` in config also allows `.` and `-`. |
| `limits.memory` | `"4g"` | Memory limit. |
| `limits.cpus` | `2.0` | CPU limit. |
| `limits.pids` | `512` | Process limit. |

A profile is checked before every run:

- the project and every extra mount must exist;
- `egress_allow` is allowed only with `mode = "proxy"`;
- a secret name may contain only letters, digits and `_`, and may not start with a digit.

### Network modes

| Mode | What the agent can reach | Use it for |
|---|---|---|
| `none` (default) | Nothing at all: no model API, no gateway, not even a model on the host. | Fully offline work. No model is reachable from inside, so use `proxy` for any real session. |
| `proxy` | Only the hosts in `egress_allow`, over HTTP or HTTPS, through a filtering proxy. | Hosted providers (`api.openai.com`, `api.anthropic.com`, …) or a gateway (`gateway.example.com`). |
| `open` | Anything (podman's default network). | When you need unrestricted access. |

How `proxy` mode works:

- Wolfgang joins an internal network with no route out. A proxy container bridges it to the
  internet and lets through only the allowed hosts.
- The proxy's decisions are logged as ALLOW/DENY lines, which `podman logs wolfgang-proxy-<profile>`
  shows while the sandbox runs.
- Traffic that is not HTTP(S), and direct DNS lookups, cannot leave, whatever the agent does.
- Programs inside reach the proxy through `HTTP_PROXY`/`HTTPS_PROXY`. A program that ignores those
  variables cannot reach out.
- An allowlist entry is a host name (`api.openai.com`) or `*.example.com`, which matches
  `example.com` and every subdomain. Any port on an allowed host is allowed.

### What the container gets

- A read-only root filesystem, `--cap-drop ALL`, `no-new-privileges`, your user id mapped in, and
  the CPU, memory and process limits.
- Writable places:
  - the project;
  - the extra read-write mounts;
  - a per-profile state directory (`~/.wolfgang/sandbox-state/<profile>/`, seen inside as
    `~/.wolfgang`);
  - temporary space in `/tmp`, `/run` and `~/.cache`.
- Read-only, so that the agent cannot change them:
  - `config.toml`;
  - `extensions/` (approvals, MCP and SMCP servers);
  - `hooks/`;
  - `system_prompt.md` (which overrides `wolfgang/prompts/system.md`).

  Where one of these does not exist on the host, an empty read-only stand-in is mounted, so the
  agent cannot create it for the next run either.
- Secrets: with podman 4.5 or later, `secrets.inject` uses podman secrets, never written into the
  image or the configuration. Older podman falls back to `-e NAME=value`, which `podman inspect`
  shows.

Inside, Wolfgang knows it is sandboxed from the `WOLFGANG_SANDBOX` variable and a read-only marker
at `/etc/wolfgang/sandbox.json`. The marker wins if the two disagree, because the agent cannot
change it.

## The voucher: what a gateway can check

**Why:** a gateway cannot see your machine. The launcher, which runs outside the container, signs a
**voucher** stating the sandbox it actually started. Wolfgang forwards it with every request, so
the gateway can require that requests come from a sandbox like the one it expects.

Some terms used below:

- **posture**: the sandbox settings a gateway can check. These are the profile name, the network
  mode, the allowed hosts (`egress`), the published ports (`ingress`) and the fact that the
  configuration is read-only.
- **`config_hash`**: a hash of exactly that posture (`canonical_sha256` of `profile`,
  `network_mode`, `egress`, `ingress` and `readonly`, OAA spec 05 §1). A gateway can recompute it
  from the voucher. It is the `profile_sha256` that `wolfgang sandbox show` prints. Mounts, limits
  and secrets do not change it.
- **`cnf`**: the public half of the per-run **sandbox key** (see below).
- **`image`**: the digest of the image that was started.

A voucher has these fields: `v`, `launcher`, `agent`, the posture, `config_hash`, `iat`, `exp`,
`cnf` and `image`. It is signed with the launcher key, `~/.wolfgang/sandbox_launcher.key` (ed25519,
made on first use), which is **never mounted into the container**. A compromised agent inside can
only tell the truth about its sandbox, or send nothing.

### Prerequisites for the voucher to reach a gateway

The sandbox works the same with any provider. The voucher is only sent to an OAA gateway, and only
when three things hold:

1. The model is an OAA gateway model (`backend = "malgra"`).
2. It has an attestation key (`jwt_key_file` or `jwt_secret`; see
   [Signing requests as your agent](gateway.md#signing-requests-as-your-agent)). The voucher rides
   inside the signed attestation, in its `env.sandbox` claim.
3. The voucher's `agent` equals the attestation's `sub`:
   - The launcher takes the `jwt_sub` (or `agent_id`) of the model you pass with `-m` after `--`,
     reading it from the host's `config.toml`. Otherwise it uses `wolfgang`.
   - When the session uses your default model, pass `--agent <its jwt_sub>`.
   - On a mismatch, the gateway refuses with `sandbox_agent_mismatch`.

### The sandbox key and the image

A voucher alone says that a container was started. Two further statements tie requests to it (OAA
spec 05 §3):

- **Sandbox key.** For every run the launcher creates a fresh ed25519 key pair. The public key goes
  into the voucher (`cnf`). The private key is mounted read-only at `/etc/wolfgang/sandbox-key`.
  Wolfgang loads it once, at start, keeps it in memory only, and signs a proof into every
  attestation, over that attestation's id, its request hash and its tool calls. A gateway accepts
  the voucher only together with such a proof. So a voucher and an agent key copied out of the
  container are not enough to attest from outside it.
- **Image.** The voucher states the digest of the image that was started, and the container is
  started from exactly that image, by id. `sandbox run` prints the digest.

**Lifetime.** A voucher is valid for 15 minutes. The launcher issues a new one every 5 minutes
while the container runs, and stops once the container ends.

**How the key is kept inside.** As soon as Wolfgang holds the key, it tells the launcher, which
empties the key file. From then on the key exists only in Wolfgang's memory. Wolfgang also marks its
process as not dumpable, so a command the agent runs can read neither the file nor Wolfgang's
memory. Every run has its own voucher and key, in a directory the launcher removes when the
container ends. Wolfgang's file tools refuse the key path in any case.

What this does not cover:

- code running inside the Wolfgang process itself (a plugin, a hook) can use the key while the
  container lives;
- the launcher's host handles the key and is trusted with it, as it is with the launcher key.

### Registering the launcher with a gateway

```bash
wolfgang sandbox keygen        # prints the launcher's public key and the registration
```

Register the public key with the gateway under the launcher id `default`, the id every voucher from
this launcher carries. What the gateway then requires is its own policy. OAA spec 05 §5 names what
it may require, and the refusal code for each:

| The gateway may require | Refusal code |
|---|---|
| a sandbox at all | `sandbox_missing` |
| a valid voucher from a registered launcher, for this agent | `sandbox_invalid`, `sandbox_agent_mismatch` |
| certain network modes (for example `none` and `proxy`) | `sandbox_network_mode` |
| egress only to hosts on its own allowlist | `sandbox_egress` |
| read-only configuration | `sandbox_readonly` |
| a sandbox key, and so a proof on every request | `sandbox_unbound`, `sandbox_proof_invalid` |
| only listed images (the digest `sandbox run` prints) | `sandbox_image` |

The verified posture appears in the header (`🛡 sbx:…`), in the `OAA-Sandbox` response header
(`X-Malgra-Sandbox` before OAA 1.3) and in the signed receipt's `sandbox` field (`"dev@abc123def456"` or `"none"`). To check a voucher
yourself, use `python -m wolfgang.plugins.malgra.oaa_verify voucher '<sbx1.…>' --launcher
default=<hex>` (see [the offline verifier](gateway.md#the-offline-verifier)). OAA's
`specs/05-sandbox-vouchers.md` has the full trust model.
