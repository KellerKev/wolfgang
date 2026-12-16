"""Provider preset catalog: pure data, zero app imports.

Each entry describes how to onboard one provider — endpoint, wire format,
auth convention, model discovery, and best-practice defaults — so
``/provider add <name>`` can generate ``[[custom_models]]`` entries without
hand-written TOML. Hosted API keys are referenced as ``${secret:NAME}`` and
live in the encrypted store (or as env vars: resolution is env-first, so an
exported key needs no store at all — that's why key_env == secret_name).

Endpoints/quirks verified against provider docs 2026-07; ``recommended``
model slugs are suggestions shown in the picker (live /v1/models listings
take precedence) and move fast — re-check when they misbehave.
"""

CATALOG = {
    # ---------------- hosted: aggregators ----------------
    "openrouter": {
        "display": "OpenRouter",
        "kind": "hosted",
        "endpoint": "https://openrouter.ai/api/v1",
        "backend": "openai",
        "key_env": "OPENROUTER_API_KEY",
        "secret_name": "OPENROUTER_API_KEY",
        "key_url": "https://openrouter.ai/keys",
        "models_auth_required": False,
        # Optional attribution headers (OpenRouter convention for app ranking).
        "extra_headers": {
            "HTTP-Referer": "https://github.com/KellerKev/wolfgang",
            "X-Title": "Wolfgang",
        },
        "recommended": [
            {"model_id": "deepseek/deepseek-v4.1-flash", "context_window": 1048576},
            {"model_id": "z-ai/glm-5.3", "context_window": 1048576},
            {"model_id": "moonshotai/kimi-k3.1-pro", "context_window": 1048576},
            {"model_id": "qwen/qwen3-coder-next", "context_window": 262144},
        ],
        "residency": None,
        "notes": "One key, hundreds of models. Residency depends on the routed upstream provider.",
        "tools": True,
    },
    "huggingface": {
        "display": "Hugging Face Inference Providers",
        "kind": "hosted",
        "endpoint": "https://router.huggingface.co/v1",
        "backend": "openai",
        "key_env": "HF_TOKEN",
        "secret_name": "HF_TOKEN",
        "key_url": "https://huggingface.co/settings/tokens",
        "models_auth_required": True,
        "recommended": [
            {"model_id": "Qwen/Qwen3-Coder-480B-A35B-Instruct", "context_window": 131072},
            {"model_id": "openai/gpt-oss-120b", "context_window": 131072},
        ],
        "residency": None,
        "notes": ("Router across many providers. Model ids may carry a :provider suffix "
                  "(e.g. openai/gpt-oss-120b:groq) to pin the upstream; default is auto-routing."),
        "tools": True,
    },

    # ---------------- hosted: model makers and inference clouds ----------------
    # No fixed model list for providers whose line-up changes every few months: the live
    # /models listing is used (chat models only, newest first), and any id can be named.
    "openai": {
        "display": "OpenAI",
        "kind": "hosted",
        "endpoint": "https://api.openai.com/v1",
        "backend": "openai",
        "key_env": "OPENAI_API_KEY",
        "secret_name": "OPENAI_API_KEY",
        "key_url": "https://platform.openai.com/api-keys",
        "models_auth_required": True,
        "recommended": [],
        "prefer": r"^(?:gpt-|o\d)",
        # reasoning models: max_completion_tokens, default temperature only, reasoning_effort
        "reasoning": r"^(?:o\d|gpt-5)",
        "exclude": (r"(?:^|[-_/.])(?:tts|whisper|dall-e|davinci|babbage|embedding|moderation|"
                    r"realtime|audio|transcribe|image|search|sora|computer-use|instruct)(?:$|[-_/.])"),
        "residency": None,
        "notes": "OpenAI's own API. Models are listed live from your account.",
        "tools": True,
    },
    "anthropic": {
        "display": "Anthropic",
        "kind": "hosted",
        "endpoint": "https://api.anthropic.com",
        "backend": "anthropic",
        "key_env": "ANTHROPIC_API_KEY",
        "secret_name": "ANTHROPIC_API_KEY",
        "key_url": "https://console.anthropic.com/settings/keys",
        "models_auth_required": True,
        # Anthropic lists models with its own key header.
        "key_header": "x-api-key",
        "models_headers": {"anthropic-version": "2023-06-01"},
        "recommended": [
            {"model_id": "claude-sonnet-5-5", "context_window": 200000},
            {"model_id": "claude-opus-5-5", "context_window": 200000},
            {"model_id": "claude-haiku-5-5", "context_window": 200000},
        ],
        "prefer": r"^claude-",
        "residency": None,
        "notes": "Claude models, through Anthropic's OpenAI-compatible API.",
        "tools": True,
    },
    "gemini": {
        "display": "Google Gemini",
        "kind": "hosted",
        "endpoint": "https://generativelanguage.googleapis.com/v1beta/openai",
        "backend": "openai",
        "key_env": "GEMINI_API_KEY",
        "secret_name": "GEMINI_API_KEY",
        "key_url": "https://aistudio.google.com/apikey",
        "models_auth_required": True,
        "recommended": [],
        "strip_prefix": "models/",
        "prefer": r"^gemini-",
        "exclude": r"embedding|imagen|veo|aqa|tts|image|live|audio|learnlm|gemma",
        "residency": None,
        "notes": "Gemini models, through Google's OpenAI-compatible endpoint.",
        "tools": True,
    },
    "groq": {
        "display": "Groq",
        "kind": "hosted",
        "endpoint": "https://api.groq.com/openai/v1",
        "backend": "openai",
        "key_env": "GROQ_API_KEY",
        "secret_name": "GROQ_API_KEY",
        "key_url": "https://console.groq.com/keys",
        "models_auth_required": True,
        "recommended": [
            {"model_id": "openai/gpt-oss-120b", "context_window": 131072},
        ],
        "exclude": r"whisper|guard|tts|playai|distil",
        "reasoning": r"^openai/gpt-oss",
        "residency": None,
        "notes": "Fast inference of open-weight models.",
        "tools": True,
    },
    "ollama-cloud": {
        "display": "Ollama Cloud",
        "kind": "hosted",
        "endpoint": "https://ollama.com/v1",
        "backend": "openai",
        "key_env": "OLLAMA_API_KEY",
        "secret_name": "OLLAMA_API_KEY",
        "key_url": "https://ollama.com/settings/keys",
        "models_auth_required": True,
        # The most pulled of Ollama's cloud models that call tools (ollama.com/search?c=cloud,
        # December 2026); a model no longer listed is skipped.
        "recommended": [
            {"model_id": "deepseek-v4.1-flash", "context_window": 1048576},
            {"model_id": "glm-5.3", "context_window": 1048576},
            {"model_id": "kimi-k3.1-pro", "context_window": 1048576},
            {"model_id": "gpt-oss:120b", "context_window": 131072},
        ],
        "reasoning": r"^gpt-oss",
        "residency": None,
        "notes": "Open-weight models run by Ollama, with an Ollama account key.",
        "tools": True,
    },

    # ---------------- hosted: EU ----------------
    "mistral": {
        "display": "Mistral La Plateforme",
        "kind": "hosted",
        "endpoint": "https://api.mistral.ai/v1",
        "backend": "openai",
        "key_env": "MISTRAL_API_KEY",
        "secret_name": "MISTRAL_API_KEY",
        "key_url": "https://console.mistral.ai/api-keys",
        "models_auth_required": True,
        "recommended": [
            {"model_id": "mistral-large-latest", "context_window": 262144},
        ],
        # When the alias is not listed, `--recommended` falls back to the newest Mistral Large.
        "prefer": r"^mistral-large",
        "residency": "eu",
        "residency_note": "Mistral AI, France",
        "notes": "OpenAI-compatible chat/completions incl. streaming and tool calls.",
        "tools": True,
    },
    "scaleway": {
        "display": "Scaleway Generative APIs",
        "kind": "hosted",
        "endpoint": "https://api.scaleway.ai/v1",
        "backend": "openai",
        "key_env": "SCW_SECRET_KEY",
        "secret_name": "SCW_SECRET_KEY",
        "key_url": "https://console.scaleway.com/iam/api-keys",
        "models_auth_required": True,
        "recommended": [
            {"model_id": "qwen3-coder-30b-a3b-instruct", "context_window": 131072},
            {"model_id": "gpt-oss-120b", "context_window": 131072},
        ],
        "residency": "eu",
        "residency_note": "Scaleway, France (fr-par)",
        "notes": "IAM secret key as bearer. Serverless, EU-hosted open-weight models.",
        "tools": True,
    },
    "nebius": {
        "display": "Nebius AI Studio",
        "kind": "hosted",
        "endpoint": "https://api.studio.nebius.ai/v1",
        "backend": "openai",
        "key_env": "NEBIUS_API_KEY",
        "secret_name": "NEBIUS_API_KEY",
        "key_url": "https://studio.nebius.ai/settings/api-keys",
        "models_auth_required": True,
        "recommended": [
            {"model_id": "Qwen/Qwen3-Coder-480B-A35B-Instruct", "context_window": 131072},
            {"model_id": "deepseek-ai/DeepSeek-V3", "context_window": 131072},
        ],
        "residency": "eu",
        "residency_note": "Nebius, EU datacenters (Finland/France)",
        "notes": "OpenAI-compatible inference over EU-hosted open-weight models.",
        "tools": True,
    },

    # ---------------- local runtimes ----------------
    "ollama": {
        "display": "Ollama",
        "kind": "local",
        "endpoint": "http://localhost:11434/v1",
        "backend": "ollama",
        "probe": "http://localhost:11434/api/tags",
        "defaults": {"context_window": 32768, "temperature": 0.7, "max_tokens": 8192},
        "residency": "local",
        "tools": True,
        "hints": {
            "unreachable": ("Ollama not reachable on :11434 — install from https://ollama.com, "
                            "run `ollama serve`, then e.g. `ollama pull qwen2.5-coder` and retry."),
            "post_add": ("⚠ Ollama's default num_ctx is 4096 — agent prompts get silently "
                         "truncated. Fix: OLLAMA_CONTEXT_LENGTH=32768 ollama serve "
                         "(or set num_ctx in a Modelfile). Wolfgang sets context_window for "
                         "its own compaction, but the server-side window must match."),
        },
    },
    "lmstudio": {
        "display": "LM Studio",
        "kind": "local",
        "endpoint": "http://localhost:1234/v1",
        "backend": "openai",  # localhost => local no-auth transport (ollama plugin classifier)
        "probe": "http://localhost:1234/v1/models",
        "defaults": {"context_window": 32768, "temperature": 0.7, "max_tokens": 8192},
        "residency": "local",
        "tools": True,
        "hints": {
            "unreachable": ("LM Studio not reachable on :1234 — open LM Studio, load a model, "
                            "and enable the local server (Developer tab → Start Server)."),
        },
    },
    "vllm": {
        "display": "vLLM",
        "kind": "local",
        "endpoint": "http://localhost:8000/v1",
        "backend": "openai",  # localhost => local no-auth transport (ollama plugin classifier)
        "probe": "http://localhost:8000/v1/models",
        "defaults": {"context_window": 32768, "temperature": 0.7, "max_tokens": 8192},
        "residency": "local",
        "tools": True,
        "hints": {
            "unreachable": ("vLLM not reachable on :8000 — start it with e.g.:\n"
                            "  vllm serve Qwen/Qwen2.5-Coder-32B-Instruct \\\n"
                            "    --enable-auto-tool-choice --tool-call-parser hermes\n"
                            "(--enable-auto-tool-choice is required for Wolfgang's tool calling; "
                            "the parser depends on the model family)"),
            "post_add": ("If tool calls fail, relaunch vLLM with --enable-auto-tool-choice "
                         "--tool-call-parser <parser> (e.g. hermes for Qwen/Hermes-style models)."),
        },
    },
    "llamacpp": {
        "display": "llama.cpp (llama-server)",
        "kind": "local",
        "endpoint": "http://localhost:8080/v1",
        "backend": "openai",  # localhost => local no-auth transport (ollama plugin classifier)
        "probe": "http://localhost:8080/v1/models",
        "defaults": {"context_window": 32768, "temperature": 0.7, "max_tokens": 8192},
        "residency": "local",
        "tools": True,
        "hints": {
            "unreachable": ("llama.cpp not reachable on :8080 — start it with e.g.:\n"
                            "  llama-server -m model.gguf -c 32768 --jinja\n"
                            "(--jinja enables the chat-template engine required for tool calls)"),
            "post_add": ("If tool calls fail, make sure llama-server was started with --jinja "
                         "(and -c <ctx> large enough for agent prompts)."),
        },
    },
    "mlx": {
        "display": "MLX (mlx_lm.server)",
        "kind": "local",
        "endpoint": "http://localhost:8080/v1",
        "backend": "openai",  # localhost => local no-auth transport (ollama plugin classifier)
        "probe": "http://localhost:8080/v1/models",
        "defaults": {"context_window": 32768, "temperature": 0.7, "max_tokens": 8192},
        "residency": "local",
        # Basic OpenAI compat; tool-calling support is version-dependent — off
        # until verified against the running server.
        "tools": False,
        "hints": {
            "unreachable": ("mlx_lm server not reachable on :8080 — start it with e.g.:\n"
                            "  mlx_lm.server --model mlx-community/Qwen2.5-Coder-32B-Instruct-4bit\n"
                            "(note: llama.cpp also defaults to :8080 — if that's what is running, "
                            "use /provider add llamacpp)"),
            "post_add": ("Tool calling is disabled for this entry (mlx_lm support varies by "
                         "version). If your mlx_lm supports tools, set tools = true on the "
                         "[[custom_models]] entry."),
        },
    },
    # Any OAA gateway (an operator running one, or your own): the address comes from the user,
    # everything else from the gateway (onboard.add_gateway).
    "oaa-gateway": {
        "display": "OAA gateway",
        "kind": "gateway",
        "backend": "malgra",
        "models_auth_required": True,
        "recommended": [],
        "notes": ("Encrypted channel, pinned instance key, receipts verified on every answer: "
                  "/provider add oaa-gateway <gateway URL> [model] [--keys-url URL]"),
        "tools": True,
    },
}


def get(name):
    """Catalog entry by normalized name ('LM Studio' -> lmstudio), or None."""
    key = (name or "").strip().lower().replace(" ", "").replace("-", "").replace("_", "")
    for k in CATALOG:
        if k.replace("-", "") == key:
            return CATALOG[k]
    return None


def canonical_name(name):
    """Catalog key for a user-given name, or None."""
    entry = get(name)
    for k, v in CATALOG.items():
        if v is entry:
            return k
    return None


def local_runtimes():
    return [(k, v) for k, v in CATALOG.items() if v["kind"] == "local"]


def gateways():
    return [(k, v) for k, v in CATALOG.items() if v["kind"] == "gateway"]


def hosted_providers():
    return [(k, v) for k, v in CATALOG.items() if v["kind"] == "hosted"]


def eu_hosted():
    return [(k, v) for k, v in CATALOG.items() if v.get("residency") == "eu"]
