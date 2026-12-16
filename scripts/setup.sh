#!/bin/sh
# Wolfgang setup: install Wolfgang if needed and connect it to a model provider in one step.
#
#   sh setup.sh ollama                 # local Ollama on this machine (no key)
#   sh setup.sh ollama <key>           # Ollama Cloud: its most popular models, with your key
#
#   sh setup.sh openai                 # asks for the key; adds OpenAI's newest GPT model
#   sh setup.sh openai --model gpt-5   # a model you choose
#   sh setup.sh anthropic              # asks for the key; adds Claude Sonnet, Opus and Haiku
#   sh setup.sh anthropic --model claude-opus-5-5
#   sh setup.sh gemini                 # asks for your Google AI Studio key; adds the newest Gemini
#   sh setup.sh groq                   # asks for your Groq key; adds gpt-oss-120b
#   sh setup.sh mistral                # asks for your Mistral key; adds Mistral Large (EU-hosted)
#   sh setup.sh openrouter             # asks for your OpenRouter key; adds DeepSeek, GLM, Kimi, Qwen
#   sh setup.sh openrouter --model anthropic/claude-opus-5.5   # any model OpenRouter routes to
#
#   # no key on the screen or in your history: hand it over in the provider's variable
#   OPENAI_API_KEY="$(pass show openai)" sh setup.sh openai --yes
#   ANTHROPIC_API_KEY="$(security find-generic-password -s anthropic -w)" sh setup.sh anthropic
#   GEMINI_API_KEY="$(pass show gemini)" sh setup.sh gemini --yes
#   OPENROUTER_API_KEY="$(pass show openrouter)" sh setup.sh openrouter --yes
#
#   Any other preset works the same way (`wolfgang provider list`).
#
# Options:
#   --key KEY     the API key (also the second argument; see the note below)
#   --model ID    add this model instead of the provider's recommended ones
#   --yes, -y     ask nothing: protect the key store with a key file, install what is missing
#   --no-install  stop instead of installing Wolfgang when it is missing
#
# Without a key on the command line the script asks for it without showing it, or takes it from
# the provider's environment variable (OLLAMA_API_KEY, OPENAI_API_KEY, ...). A key typed as an
# argument stays in your shell history. The key is kept in Wolfgang's encrypted secret store,
# never in config.toml.
#
# Works on Linux and macOS with /bin/sh. Nothing here needs root.
set -eu

PROVIDER=""
KEY=""
MODEL=""
YES=0
INSTALL=1

say()  { printf '%s\n' "$*"; }
step() { printf '\n==> %s\n' "$*"; }
die()  { printf 'setup: %s\n' "$*" >&2; exit 1; }

usage() { awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"; }

while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        --key) [ $# -ge 2 ] || die "--key needs a value"; KEY=$2; shift 2 ;;
        --key=*) KEY=${1#--key=}; shift ;;
        --model) [ $# -ge 2 ] || die "--model needs a value"; MODEL=$2; shift 2 ;;
        --model=*) MODEL=${1#--model=}; shift ;;
        -y|--yes) YES=1; shift ;;
        --no-install) INSTALL=0; shift ;;
        -*) die "unknown option $1 (see --help)" ;;
        *)
            if [ -z "$PROVIDER" ]; then PROVIDER=$1
            elif [ -z "$KEY" ]; then KEY=$1
            else die "unexpected argument $1 (see --help)"; fi
            shift ;;
    esac
done
[ -n "$PROVIDER" ] || { usage; exit 2; }

# Questions go to the terminal even when the script itself is piped into sh.
TTY=""
if [ -r /dev/tty ] && [ -w /dev/tty ] && (: </dev/tty) 2>/dev/null; then TTY=/dev/tty; fi

ask() {         # ask "question" default -> REPLY
    if [ "$YES" = 1 ] || [ -z "$TTY" ]; then REPLY=$2; return; fi
    printf '%s ' "$1" >"$TTY"
    IFS= read -r REPLY <"$TTY" || REPLY=""
    [ -n "$REPLY" ] || REPLY=$2
}

ask_secret() {  # ask_secret "prompt" -> REPLY, not echoed
    [ -n "$TTY" ] || die "no terminal to ask on (${1%% (*}): ${NOTTY_HINT:-run it in a terminal}"
    stty -echo <"$TTY" 2>/dev/null || true      # before the prompt, so no keystroke is echoed
    printf '%s: ' "$1" >"$TTY"
    IFS= read -r REPLY <"$TTY" || REPLY=""
    stty echo <"$TTY" 2>/dev/null || true
    printf '\n' >"$TTY"
}

# --- 1. Wolfgang ---------------------------------------------------------------------------------

find_wolfgang() {
    if command -v wolfgang >/dev/null 2>&1; then WG=$(command -v wolfgang); return 0; fi
    for d in "$(uv tool dir --bin 2>/dev/null || true)" "$HOME/.local/bin"; do
        if [ -n "$d" ] && [ -x "$d/wolfgang" ]; then WG="$d/wolfgang"; return 0; fi
    done
    return 1
}

WG=""
if find_wolfgang; then
    step "Wolfgang found: $("$WG" --version 2>/dev/null || echo "$WG")"
else
    [ "$INSTALL" = 1 ] || die "Wolfgang is not installed (uv tool install wolfgang-agent)"
    step "Installing Wolfgang (PyPI package wolfgang-agent)"
    if ! command -v uv >/dev/null 2>&1 && ! command -v pipx >/dev/null 2>&1; then
        ask "Wolfgang is installed with uv, which is missing. Install uv from astral.sh now? [Y/n]" y
        case "$REPLY" in [Nn]*) die "install uv (https://docs.astral.sh/uv/) or pipx, then run this again" ;; esac
        command -v curl >/dev/null 2>&1 || die "curl is needed to install uv"
        curl -LsSf https://astral.sh/uv/install.sh | sh
        PATH="$HOME/.local/bin:$PATH"
    fi
    if command -v uv >/dev/null 2>&1; then
        uv tool install wolfgang-agent
    else
        pipx install wolfgang-agent
    fi
    find_wolfgang || die "Wolfgang was installed but is not on PATH; open a new terminal and run this again"
    say "Installed: $("$WG" --version)"
fi

# --- 2. The provider -----------------------------------------------------------------------------

case "$PROVIDER" in
    ollama|Ollama)
        # A key (given, or in OLLAMA_API_KEY) means Ollama's hosted models; none means the local app.
        if [ -n "$KEY" ] || [ -n "${OLLAMA_API_KEY:-}" ]; then PRESET=ollama-cloud; else PRESET=ollama; fi ;;
    *) PRESET=$PROVIDER ;;
esac

INFO=$("$WG" provider show "$PRESET" 2>/dev/null) ||
    die "unknown provider '$PROVIDER' (the choices: wolfgang provider list --offline)"
field() { printf '%s\n' "$INFO" | sed -n "s/^$1=//p" | head -1; }
PRESET=$(field name)
KIND=$(field kind)
KEY_ENV=$(field key_env)

# --- 3. Local Ollama -----------------------------------------------------------------------------

if [ "$PRESET" = ollama ]; then
    step "Local Ollama"
    if ! curl -fsS -m 3 http://localhost:11434/api/tags >/dev/null 2>&1; then
        die "Ollama is not running on this machine. Install it from https://ollama.com and start it, or give an Ollama Cloud key: sh $0 ollama <key>"
    fi
    if ! curl -fsS -m 3 http://localhost:11434/api/tags | grep -q '"name"'; then
        ask "No model is pulled yet. Pull gpt-oss:20b (about 14 GB) now? [Y/n]" y
        case "$REPLY" in [Nn]*) die "pull a model with 'ollama pull <name>', then run this again" ;; esac
        command -v ollama >/dev/null 2>&1 || die "the ollama command is not on PATH"
        ollama pull gpt-oss:20b
    fi
    if [ -n "$MODEL" ]; then "$WG" provider add ollama "$MODEL"; else "$WG" provider add ollama; fi
    step "Done. Start Wolfgang in a project folder:  cd my-project && wolfgang"
    exit 0
fi

if [ "$KIND" != hosted ]; then
    if [ -n "$MODEL" ]; then "$WG" provider add "$PRESET" "$MODEL"; else "$WG" provider add "$PRESET"; fi
    step "Done. Start Wolfgang in a project folder:  cd my-project && wolfgang"
    exit 0
fi

# --- 4. The key and the encrypted store ----------------------------------------------------------

if [ -z "$KEY" ] && [ -n "$KEY_ENV" ]; then
    eval "KEY=\${$KEY_ENV:-}"
fi
if [ -z "$KEY" ]; then
    NOTTY_HINT="set $KEY_ENV or pass --key"
    ask_secret "API key for $PRESET (input hidden)"
    KEY=$REPLY
fi
[ -n "$KEY" ] || die "no key given"

KEYFILE="${XDG_CONFIG_HOME:-$HOME/.config}/wolfgang/secrets.key"
STORE="${WOLFGANG_HOME:-$HOME/.wolfgang}/secrets/store.enc"
if [ -n "${WOLFGANG_SECRETS_KEY_FILE:-}" ] || [ -n "${WOLFGANG_SECRETS_PASSPHRASE:-}" ]; then
    :   # the caller says how the store is unlocked
elif [ -f "$KEYFILE" ]; then
    export WOLFGANG_SECRETS_KEY_FILE="$KEYFILE"
elif [ -f "$STORE" ]; then
    step "Your secret store is protected by a passphrase"
    ask_secret "Passphrase"
    export WOLFGANG_SECRETS_PASSPHRASE="$REPLY"
else
    step "Wolfgang keeps API keys in an encrypted store"
    say "  f) a key file, readable by you only: Wolfgang starts without asking"
    say "     ($KEYFILE)"
    say "  p) a passphrase: Wolfgang asks for it once at every start"
    ask "Protect the store with [f]ile or [p]assphrase? [f]" f
    case "$REPLY" in
        [Pp]*)
            ask_secret "New passphrase"; P1=$REPLY
            ask_secret "Repeat it"; [ "$REPLY" = "$P1" ] || die "the passphrases differ"
            [ -n "$P1" ] || die "empty passphrase"
            export WOLFGANG_SECRETS_PASSPHRASE="$P1" ;;
        *)
            ( umask 077
              mkdir -p "$(dirname "$KEYFILE")"
              if command -v openssl >/dev/null 2>&1; then
                  openssl rand -base64 32 | tr '+/' '-_' >"$KEYFILE"
              else
                  python3 -I -c 'import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())' >"$KEYFILE"
              fi )
            export WOLFGANG_SECRETS_KEY_FILE="$KEYFILE"
            say "Key file written (readable by you only): $KEYFILE" ;;
    esac
fi

# --- 5. Add the models ---------------------------------------------------------------------------

step "Adding $PRESET"
if [ -n "$MODEL" ]; then
    printf '%s\n' "$KEY" | "$WG" provider add "$PRESET" "$MODEL" --key-stdin
else
    printf '%s\n' "$KEY" | "$WG" provider add "$PRESET" --recommended --key-stdin
fi
KEY=""

step "Done. Start Wolfgang in a project folder:  cd my-project && wolfgang"
say "Switch models with /m; add more with: wolfgang provider add $PRESET <model id>"
