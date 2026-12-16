"""wolfgang provider: set up a model provider in one step (the same as /provider inside Wolfgang).

    wolfgang provider list [--offline] [--json]
    wolfgang provider add <hosted> [model] [--name N] [--recommended] [--key-stdin]
        hosted: openai, anthropic, gemini, groq, ollama-cloud, mistral, scaleway, nebius,
                openrouter, huggingface
        --recommended adds every recommended model the provider offers, instead of one
    wolfgang provider add <local> [model] [http://host:port/v1]
        local: ollama, lmstudio, vllm, llamacpp, mlx
    wolfgang provider add oaa-gateway https://gateway.example [model] [--keys-url URL]
        [--agent-id ID --agent-key FILE [--jwt-alg RS256]] [--key-stdin]
    wolfgang provider show <name>     one preset as key=value lines (kind, endpoint, key_env, ...)
    wolfgang provider rm <name>

API keys are never taken as command-line arguments (they would land in your shell history):
they come from the environment variable the provider uses (e.g. OPENAI_API_KEY), the encrypted
store (wolfgang secrets set NAME), a prompt, or --key-stdin. To write to the store without a
prompt, set WOLFGANG_SECRETS_PASSPHRASE or WOLFGANG_SECRETS_KEY_FILE.
"""
from __future__ import annotations

import json
import sys


class _StdoutCtx:
    tui_active = False
    failed = False

    def status(self, msg, level=""):
        if level == "error":
            self.failed = True
        print(msg, file=sys.stderr if level == "error" else sys.stdout)

    def refresh_header(self):
        pass


def main(argv: list[str]) -> int:
    from . import catalog, onboard

    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__.strip())
        return 0

    cmd, rest = argv[0], argv[1:]
    ctx = _StdoutCtx()

    if cmd == "list":
        if "--json" in rest:
            out = {k: {kk: vv for kk, vv in v.items() if kk != "hints"}
                   for k, v in catalog.CATALOG.items()}
            print(json.dumps(out, indent=2))
        else:
            onboard.list_providers(ctx, offline="--offline" in rest)
        return 0

    if cmd == "show" and rest:
        cat = catalog.get(rest[0])
        if cat is None:
            print(f"unknown provider '{rest[0]}'", file=sys.stderr)
            return 1
        print(f"name={catalog.canonical_name(rest[0])}")
        for field in ("display", "kind", "endpoint", "key_env", "key_url", "residency", "notes"):
            if cat.get(field):
                print(f"{field}={cat[field]}")
        for r in cat.get("recommended") or []:
            print(f"recommended={r['model_id']}")
        return 0

    if cmd == "add" and rest:
        name = rest[0]
        if "--key-stdin" in rest:
            cat = catalog.get(name)
            if cat and cat["kind"] == "gateway":
                url = next((t for t in rest[1:] if t.startswith(("https://", "http://"))), "")
                cat = dict(cat, secret_name=onboard.gateway_secret_name(url)) if url else None
            if cat and cat["kind"] in ("hosted", "gateway"):
                key = sys.stdin.readline().strip()
                if key:
                    from wolfgang.core import secrets
                    store = secrets._get_store(create=True)
                    if store is None:
                        print("secret store locked — set WOLFGANG_SECRETS_PASSPHRASE or "
                              "WOLFGANG_SECRETS_KEY_FILE", file=sys.stderr)
                        return 1
                    store.set(cat["secret_name"], key)
                    print(f"stored {cat['secret_name']} in the encrypted store")
            rest = [t for t in rest if t != "--key-stdin"]
        args = " ".join(["add"] + rest + ["--yes"])
        from . import _cmd_provider
        added = _cmd_provider(args, ctx)
        return 0 if added and not ctx.failed else 1

    if cmd in ("rm", "remove") and len(rest) >= 1:
        onboard.remove_provider(rest[0], ctx)
        return 0

    print(__doc__.strip())
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
