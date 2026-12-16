"""/provider slash command — provider presets for hosted (OpenRouter, Mistral,
Scaleway, Nebius, HuggingFace) and local (Ollama, LM Studio, vLLM, llama.cpp,
MLX) backends.

Presets are config generators over the existing openai_compat inference path:
no new Provider classes, keys in the encrypted secret store as
``${secret:NAME}`` refs, models discovered live where possible. Scriptable via
``wolfgang provider``.
"""
from __future__ import annotations

import logging

log = logging.getLogger("wolfgang")


def _cmd_provider(args, ctx):
    from . import onboard

    parts = (args or "").split()
    sub = parts[0].lower() if parts else "list"

    if sub == "list":
        onboard.list_providers(ctx, offline="--offline" in parts)
        return

    if sub == "add" and len(parts) >= 2:
        name = parts[1]
        model = None
        entry_name = None
        endpoint = None
        yes = False
        recommended = False
        gateway_opts = {}
        flags = {"--keys-url": "keys_url", "--agent-id": "agent_id", "--agent-key": "agent_key",
                 "--jwt-alg": "jwt_alg"}
        rest = parts[2:]
        i = 0
        while i < len(rest):
            tok = rest[i]
            if tok in flags and i + 1 < len(rest):
                gateway_opts[flags[tok]] = rest[i + 1]; i += 2
            elif tok == "--name" and i + 1 < len(rest):
                entry_name = rest[i + 1]; i += 2
            elif tok in ("--yes", "-y"):
                yes = True; i += 1
            elif tok == "--recommended":
                recommended = True; i += 1
            elif tok.startswith("http://") or tok.startswith("https://"):
                endpoint = tok; i += 1
            elif model is None:
                model = tok; i += 1
            else:
                i += 1
        if recommended:
            gateway_opts["recommended"] = True
        return onboard.add_provider(name, ctx, model=model, entry_name=entry_name,
                                    yes=yes, endpoint=endpoint, **gateway_opts)

    if sub in ("rm", "remove") and len(parts) >= 2:
        onboard.remove_provider(parts[1], ctx)
        return

    ctx.status("usage: /provider [list [--offline] | add <name> [model] [url] [--name N] [--yes] "
               "[--recommended] | rm <name>]  — hosted: openai, anthropic, gemini, groq, "
               "ollama-cloud, openrouter, huggingface, mistral, scaleway, nebius; local: ollama, "
               "lmstudio, vllm, llamacpp, mlx; oaa-gateway <url> [--keys-url URL] "
               "[--agent-id ID --agent-key FILE]", "")


def _help_section() -> str:
    return ("/provider — provider presets: list, add <name> (openai/anthropic/gemini/groq/"
            "ollama-cloud/openrouter/huggingface/mistral/scaleway/nebius, local ollama/lmstudio/vllm/"
            "llamacpp/mlx, oaa-gateway <url>), rm <name>; keys go to the encrypted store")


def register(host=None) -> None:
    if host is None or not hasattr(host, "add_cli_command"):
        return
    host.add_cli_command("provider", _cmd_provider, help="provider presets (add models fast)",
                         aliases=("providers",))
    if hasattr(host, "add_help_section"):
        host.add_help_section(_help_section)
