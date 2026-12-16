"""Provider-preset onboarding: /provider add|list|rm.

Turns a catalog entry into working ``[[custom_models]]`` config: resolve the
API key (env → encrypted store → prompt; never plaintext in config.toml),
discover models, write entries with best-practice params and a ``preset``
provenance tag, and offer to switch. Local runtimes are probed on their
conventional port with actionable hints when unreachable.
"""
from __future__ import annotations

import getpass
import logging
import re
from urllib.parse import urlsplit

from wolfgang import app

from . import catalog

log = logging.getLogger("wolfgang")

# Embedding and reranking models: an agent cannot chat with them. By name, because few servers
# say what a model is for (bge-*, e5-*, gte-*, *embed*, *rerank*).
_EMBED_RE = re.compile(r"embed|rerank|(?:^|[/_-])(?:bge|e5|gte)-", re.IGNORECASE)


def _entry_name(model_id: str) -> str:
    """Wolfgang-side name for a model id: last path segment, safe chars only.
    Suffixes stay distinguishable (ollama 'qwen:14b' -> qwen-14b; HF
    'model:groq' -> model-groq)."""
    base = model_id.split("/")[-1]
    return re.sub(r"[^A-Za-z0-9._-]", "-", base) or model_id


def _secret_ref(cat: dict) -> str:
    return "${secret:%s}" % cat["secret_name"]


def _resolve_key(cat: dict, ctx) -> bool:
    """Ensure the provider's API key is resolvable (env or store). May prompt
    (CLI only). Returns False (with instructions printed) when it isn't."""
    from wolfgang.core import secrets

    name = cat["secret_name"]
    if secrets.resolve(name):
        ctx.status(f"using existing {name} (env/store)", "")
        return True

    how_to = (f"set it with:  export {name}=...   or:  wolfgang secrets set {name}\n"
              f"then re-run the command. Get a key at {cat['key_url']}")
    if getattr(ctx, "tui_active", False):
        ctx.status(f"{cat['display']} needs an API key ({name}).\n{how_to}", "warning")
        return False

    try:
        key = getpass.getpass(f"{cat['display']} API key (from {cat['key_url']}): ").strip()
    except (EOFError, KeyboardInterrupt):
        ctx.status("cancelled", "")
        return False
    if not key:
        ctx.status(f"no key entered.\n{how_to}", "warning")
        return False

    store = None
    try:
        store = secrets._get_store(create=True)
    except Exception as e:
        log.warning("secret store unavailable: %s", e)
    if store is None:
        # Never fall back to plaintext config — the key stays out of disk.
        ctx.status(f"secret store locked/unavailable — key NOT saved.\n{how_to}", "error")
        return False
    store.set(name, key)
    ctx.status(f"✓ stored as ${{secret:{name}}} in the encrypted store", "success")
    return True


def _auth_headers(cat: dict) -> dict | None:
    from wolfgang.core import secrets
    if not cat.get("models_auth_required"):
        return None
    key = secrets.resolve(cat["secret_name"])
    if not key:
        return None
    if cat.get("key_header"):   # e.g. Anthropic's x-api-key
        return {cat["key_header"]: key, **(cat.get("models_headers") or {})}
    return {"Authorization": f"Bearer {key}", **(cat.get("models_headers") or {})}


def _list_hosted_models(cat: dict, ctx) -> list[str]:
    from wolfgang.plugins.openai_compat.discovery import detect_openai_models
    try:
        models = detect_openai_models(cat["endpoint"], headers=_auth_headers(cat))
    except Exception:
        models = []
    if not models:
        if cat.get("recommended"):
            ctx.status("couldn't list models from the provider — using recommended defaults", "warning")
        else:
            ctx.status("couldn't list models from the provider — name one: "
                       f"/provider add {cat.get('_id', '<name>')} <model id>", "warning")
    return _chat_models(cat, models)


def _version_key(model_id: str) -> tuple:
    """Newest-looking first: higher version numbers (5.2 before 5, 5 before 4.1), then full models
    before mini/nano/lite, then the plain id before its variants. A date or snapshot suffix
    (-2025-08-07, -20250807, -0613) is not part of the version."""
    base = re.sub(r"[-_@:](?:\d{4}-\d{2}-\d{2}|\d{8}|\d{4})$", "", model_id)
    nums = [-int(n) for n in re.findall(r"\d+", base)[:4]]
    nums += [1] * (4 - len(nums))          # a missing part sorts after any present one
    small = 1 if re.search(r"mini|nano|lite|small|tiny", model_id, re.IGNORECASE) else 0
    return (small, tuple(nums), model_id)


def _chat_models(cat: dict, models: list[str]) -> list[str]:
    """The chat models of a live listing, in the order the picker offers them: a preset's
    `strip_prefix` removed, embedding/rerank and the preset's `exclude` pattern dropped, and the
    ids matching its `prefer` pattern first, newest-looking first."""
    prefix = cat.get("strip_prefix") or ""
    ids = [m[len(prefix):] if prefix and m.startswith(prefix) else m for m in models]
    exclude = re.compile(cat["exclude"], re.IGNORECASE) if cat.get("exclude") else None
    ids = [m for m in ids if m and not _EMBED_RE.search(m) and not (exclude and exclude.search(m))]
    if cat.get("prefer"):
        prefer = re.compile(cat["prefer"])
        first = sorted((m for m in ids if prefer.search(m)), key=_version_key)
        ids = first + [m for m in ids if not prefer.search(m)]
    return ids


def _probe_local(cat: dict) -> bool:
    if not app.requests:
        return False
    try:
        r = app.requests.get(cat["probe"], timeout=2)
        return r.status_code == 200
    except Exception:
        return False


def _list_local_models(cat: dict, name: str) -> list[str]:
    if name == "ollama":
        from wolfgang.plugins.ollama import detect_ollama_models
        models = detect_ollama_models()
    else:
        from wolfgang.plugins.openai_compat.discovery import detect_openai_models
        models = detect_openai_models(cat["endpoint"])
    return [m for m in models if m and m != "default" and not _EMBED_RE.search(m)]


def _pick_model(cat: dict, available: list[str], ctx, *, yes: bool) -> list[dict]:
    """Choose model(s) to install: returns [{model_id, context_window?}, ...].
    Recommended entries come first (only those actually available when a live
    listing succeeded); free-text entry is allowed in the CLI."""
    rec = list(cat.get("recommended") or [])
    rec_ids = [r["model_id"] for r in rec]
    if available:
        # Live listing wins: recommended-and-available first, then the rest.
        ordered = [m for m in rec_ids if m in available] + [m for m in available if m not in rec_ids]
    else:
        ordered = rec_ids

    if not ordered:
        return []
    by_id = {r["model_id"]: r for r in rec}

    if yes or getattr(ctx, "tui_active", False):
        chosen = [ordered[0]]
        if getattr(ctx, "tui_active", False) and not yes:
            ctx.status(f"installing '{ordered[0]}' (first match; pass a model id to pick another)", "")
    else:
        show = ordered[:12]
        lines = []
        for i, mid in enumerate(show, 1):
            star = " ★" if mid in by_id else ""
            ctxw = by_id.get(mid, {}).get("context_window")
            lines.append(f"  {i}. {mid}{star}" + (f"  (ctx {ctxw//1024}k)" if ctxw else ""))
        more = f"  … {len(ordered) - len(show)} more (type a model id)" if len(ordered) > len(show) else ""
        ctx.status("Available models (★ recommended for coding agents):\n" + "\n".join(lines) + (f"\n{more}" if more else ""), "")
        try:
            raw = input("Pick a number or type a model id [1]: ").strip() or "1"
        except (EOFError, KeyboardInterrupt):
            return []
        if raw.isdigit() and 1 <= int(raw) <= len(show):
            chosen = [show[int(raw) - 1]]
        else:
            chosen = [raw]
    return [dict(by_id.get(mid, {"model_id": mid})) for mid in chosen]


def _write_entries(preset_id: str, cat: dict, picks: list[dict], *, with_key: bool,
                   entry_name: str | None = None, endpoint: str | None = None) -> list[str]:
    """Write [[custom_models]] entries; returns the wolfgang-side names."""
    names = []
    for pick in picks:
        mid = pick["model_id"]
        name = entry_name if (entry_name and len(picks) == 1) else _entry_name(mid)
        if app.get_custom_model(name) is not None and (app.get_custom_model(name) or {}).get("preset") != preset_id:
            name = f"{name}-{preset_id}"
        extra = {
            "tools": cat.get("tools", True),
            "preset": preset_id,
            "context_window": pick.get("context_window") or (cat.get("defaults") or {}).get("context_window"),
        }
        for k in ("temperature", "max_tokens"):
            if (cat.get("defaults") or {}).get(k) is not None:
                extra[k] = cat["defaults"][k]
        if cat.get("reasoning") and re.search(cat["reasoning"], mid):
            extra["reasoning"] = True
        if with_key:
            extra["api_key"] = _secret_ref(cat)
        if cat.get("extra_headers"):
            extra["extra_headers"] = dict(cat["extra_headers"])
        app.add_custom_model(name, endpoint or cat["endpoint"], backend=cat["backend"],
                             model_id=mid, **extra)
        names.append(name)
    return names


# --- OAA gateways ----------------------------------------------------------------------------

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_LOOPBACK = ("localhost", "127.0.0.1", "::1")


def gateway_root(url: str) -> str:
    """The gateway's root (the encrypted channel lives there): the URL without a trailing /v1."""
    root = (url or "").strip().rstrip("/")
    return root[:-3] if root.endswith("/v1") else root


def _gateway_host(url: str) -> str:
    from urllib.parse import urlparse
    return (urlparse(gateway_root(url)).hostname or "").lower()


def gateway_label(url: str) -> str:
    """A short name for entries: api.example.eu -> example."""
    labels = [x for x in _gateway_host(url).split(".") if x]
    while len(labels) > 2 and labels[0] in ("api", "gateway", "gw", "llm", "ai"):
        labels = labels[1:]
    if len(labels) >= 2 and labels[0] in ("api", "gateway", "gw", "llm", "ai"):
        labels = labels[1:]
    return re.sub(r"[^a-z0-9-]+", "-", labels[0] if labels else "gateway").strip("-") or "gateway"


def gateway_secret_name(url: str) -> str:
    return "OAA_GATEWAY_" + (re.sub(r"[^A-Z0-9]+", "_", _gateway_host(url).upper()).strip("_") or "KEY")


def _instance_key(url: str) -> str:
    """The `current` key of an OAA instance-keys document (OAA specs/01 §1)."""
    r = app.requests.get(url, timeout=10, headers={"Accept": "application/json"})
    r.raise_for_status()
    key = str((r.json() or {}).get("current") or "").lower()
    if not _HEX64.match(key):
        raise ValueError(f"{url} has no instance key in its 'current' field")
    return key


def add_gateway(url: str, ctx, *, model: str | None = None, entry_name: str | None = None,
                yes: bool = False, keys_url: str | None = None, agent_id: str | None = None,
                agent_key: str | None = None, jwt_alg: str | None = None) -> list[str]:
    """/provider add oaa-gateway <url>: an entry that talks to the gateway over the encrypted
    channel, with the gateway's instance key pinned (receipts are verified against it) and the
    API key in the encrypted store. With --keys-url the key the gateway serves must equal the key
    its operator publishes elsewhere (OAA specs/01 §1: published independently of the gateway)."""
    root = gateway_root(url)
    host = _gateway_host(root)
    if not host:
        ctx.status("usage: /provider add oaa-gateway <gateway URL> [model] [--keys-url URL]", "error")
        return []
    if not root.startswith("https://") and host not in _LOOPBACK:
        ctx.status(f"{root}: a gateway is reached over https (plain http only on this machine)", "error")
        return []
    if app.requests is None:
        ctx.status("the requests package is missing", "error")
        return []
    try:
        pinned = _instance_key(root + "/v1/instance-keys")
    except Exception as e:
        ctx.status(f"{root} did not give its instance key (/v1/instance-keys): {e}", "error")
        return []
    if keys_url:
        try:
            published = _instance_key(keys_url)
        except Exception as e:
            ctx.status(f"could not read the operator's published keys at {keys_url}: {e}", "error")
            return []
        if published != pinned:
            ctx.status(f"the gateway's instance key {pinned[:16]}… is NOT the key its operator "
                       f"publishes at {keys_url} ({published[:16]}…). Nothing added.", "error")
            return []
        ctx.status(f"✓ instance key {pinned[:16]}… is the one {keys_url} publishes", "success")
    else:
        ctx.status(f"instance key {pinned} (pinned). Compare it with the key the operator "
                   f"publishes, or pass --keys-url to have it compared.", "warning")

    cat = {"display": f"the gateway {host}", "secret_name": gateway_secret_name(root),
           "key_url": root, "models_auth_required": True, "endpoint": root + "/v1",
           "backend": "malgra", "tools": True, "recommended": []}
    if not _resolve_key(cat, ctx):
        return []
    if model:
        picks = [{"model_id": model}]
    else:
        # A gateway's catalogue is what its operator governs and the key may use: every chat
        # model it lists becomes an entry, so the model picker shows them all.
        picks = [{"model_id": m} for m in _list_hosted_models(cat, ctx)]
    if not picks:
        ctx.status("the gateway listed no models — nothing added (name one: /provider add "
                   f"oaa-gateway {root} <model>)", "warning")
        return []
    label = gateway_label(root)
    names = []
    tails = [_entry_name(p["model_id"]) for p in picks]
    for pick in picks:
        mid = pick["model_id"]
        tail = _entry_name(mid)
        if tails.count(tail) > 1:  # the same model name from two providers: keep both apart
            tail = re.sub(r"[^A-Za-z0-9._-]", "-", mid)
        name = entry_name if (entry_name and len(picks) == 1) else f"{label}-{tail}"
        extra = {"preset": "oaa-gateway", "secure": True, "tools": True,
                 "api_key": _secret_ref(cat), "malgra_instance_pubkey": pinned}
        if agent_id:
            extra["jwt_sub"] = agent_id
        if agent_key:
            extra["jwt_key_file"] = agent_key
            extra["jwt_alg"] = jwt_alg or "RS256"
        app.add_custom_model(name, root, backend="malgra", model_id=mid, **extra)
        names.append(name)
    how = (f"gateway {host}, encrypted channel, instance key pinned"
           f"{', attestations as ' + agent_id if agent_id and agent_key else ''}")
    if len(names) <= 3:
        for name in names:
            ctx.status(f"✓ added '{name}'  ({how})", "success")
    else:
        ctx.status(f"✓ added {len(names)} models from the gateway ({how}): " + ", ".join(names), "success")
    ctx.status(f"  api_key: {_secret_ref(cat)} — the key lives in the encrypted store, "
               "not in config.toml", "")
    if agent_id and not agent_key or agent_key and not agent_id:
        ctx.status("  attestations need both --agent-id and --agent-key", "warning")
    return names


def _current_model_usable() -> bool:
    """Whether a model is selected that this install can reach: a registered custom entry, or
    a model the configured provider lists."""
    try:
        current = app.get_current_model()
    except Exception:
        return False
    if not current:
        return False
    if any(cm.get("name") == current for cm in app.get_custom_models()):
        return True
    try:
        return current in (app.get_available_models() or [])
    except Exception:
        return False


def add_provider(name: str, ctx, *, model: str | None = None, entry_name: str | None = None,
                 yes: bool = False, endpoint: str | None = None, recommended: bool = False,
                 **gateway_opts) -> list[str]:
    """Add a provider's model(s). `recommended`: every recommended model of a hosted preset that
    the provider lists now (all of them when it cannot be listed), instead of one. Returns the
    names of the entries written (empty when nothing was added)."""
    cat = catalog.get(name)
    if cat is not None and cat["kind"] == "gateway":
        names = add_gateway(endpoint or "", ctx, model=model, entry_name=entry_name, yes=yes,
                            **gateway_opts)
        if names and not _current_model_usable():
            # Nothing usable selected (a fresh install, or the key came in on stdin so there is
            # no one to ask): the first of the gateway's models becomes the current one.
            app.set_current_model(names[0])
            ctx.status(f"✓ model set to {names[0]} (switch any time with /m)", "success")
        elif names and not yes and not getattr(ctx, "tui_active", False):
            try:
                if (input(f"Switch to '{names[0]}' now? [Y/n] ").strip().lower() or "y") == "y":
                    app.set_current_model(names[0])
                    ctx.status(f"✓ model set to {names[0]}", "success")
            except (EOFError, KeyboardInterrupt):
                pass
        elif names and getattr(ctx, "tui_active", False):
            ctx.status(f"switch with: /m {names[0]}", "")
        return names or []
    preset_id = catalog.canonical_name(name)
    if cat is None:
        valid = ", ".join(sorted(catalog.CATALOG))
        ctx.status(f"unknown provider '{name}' — available: {valid}", "error")
        return []

    if cat["kind"] == "hosted":
        if not _resolve_key(cat, ctx):
            return []
        if model:
            rec = {r["model_id"]: r for r in (cat.get("recommended") or [])}
            picks = [dict(rec.get(model, {"model_id": model}))]
        elif recommended and cat.get("recommended"):
            listed = _list_hosted_models(dict(cat, _id=preset_id), ctx)
            picks = [dict(r) for r in cat["recommended"] if not listed or r["model_id"] in listed]
            skipped = [r["model_id"] for r in cat["recommended"] if listed and r["model_id"] not in listed]
            if skipped:
                ctx.status(f"not offered by {cat['display']} any more, skipped: {', '.join(skipped)}", "")
            if not picks and listed:
                # None of the recommended models is offered any more: the newest-looking one the
                # provider lists, rather than nothing.
                picks = _pick_model(cat, listed, ctx, yes=True)
                if picks:
                    ctx.status(f"added {picks[0]['model_id']} instead (the first {cat['display']} "
                               f"lists); pick another with --model", "")
        else:
            picks = _pick_model(cat, _list_hosted_models(dict(cat, _id=preset_id), ctx), ctx, yes=yes)
        if not picks:
            ctx.status("no model chosen — nothing added", "warning")
            return []
        names = _write_entries(preset_id, cat, picks, with_key=True,
                               entry_name=entry_name, endpoint=endpoint)
    else:  # local runtime
        base = endpoint or cat["endpoint"]
        probe_cat = dict(cat, endpoint=base,
                         probe=cat["probe"] if not endpoint else base.rstrip("/") + "/models")
        if not _probe_local(probe_cat):
            ctx.status(cat["hints"]["unreachable"], "warning")
            return []
        available = _list_local_models(probe_cat, preset_id)
        picks = [{"model_id": model}] if model else _pick_model(cat, available, ctx, yes=yes)
        if not picks:
            ctx.status("no models found on the server — load/pull one and retry", "warning")
            return []
        # A local runtime on another machine (a GPU box on the LAN) is still a keyless local
        # server: `backend = "local"` keeps it on the no-auth local transport, where "openai"
        # would ask for an API key it does not have.
        host = (urlsplit(base).hostname or "").strip("[]")
        wcat = cat if (host in _LOOPBACK or cat["backend"] != "openai") else dict(cat, backend="local")
        names = _write_entries(preset_id, wcat, picks, with_key=False,
                               entry_name=entry_name, endpoint=base)

    for n in names:
        cm = app.get_custom_model(n) or {}
        ctxw = cm.get("context_window")
        ctx.status(f"✓ added custom model '{n}'  ({preset_id}, "
                   f"{'tools, ' if cm.get('tools') else ''}ctx {ctxw})", "success")
    if cat["kind"] == "hosted":
        ctx.status(f"  api_key: {_secret_ref(cat)} — the key lives in the encrypted store, "
                   f"not in config.toml", "")
    if (cat.get("hints") or {}).get("post_add"):
        ctx.status(cat["hints"]["post_add"], "warning")

    if names and not _current_model_usable():
        # Nothing usable selected yet (a fresh install, or the shell command, which never asks):
        # the new model becomes the current one.
        app.set_current_model(names[0])
        ctx.status(f"✓ model set to {names[0]} (switch any time with /m)", "success")
    elif names and not yes and not getattr(ctx, "tui_active", False):
        try:
            if (input(f"Switch to '{names[0]}' now? [Y/n] ").strip().lower() or "y") == "y":
                app.set_current_model(names[0])
                ctx.status(f"✓ model set to {names[0]}", "success")
        except (EOFError, KeyboardInterrupt):
            pass
    elif names and getattr(ctx, "tui_active", False):
        ctx.status(f"switch with: /m {names[0]}", "")
        try:
            ctx.refresh_header()
        except Exception:
            pass
    return names


def _configured_presets() -> dict:
    """preset id -> count of [[custom_models]] entries carrying its tag."""
    out: dict = {}
    for cm in app.get_custom_models():
        p = cm.get("preset")
        if p:
            out[p] = out.get(p, 0) + 1
    return out


def list_providers(ctx, *, offline: bool = False) -> None:
    configured = _configured_presets()

    def mark(pid):
        n = configured.get(pid)
        return f"● ({n} configured)" if n else " "

    lines = ["Provider presets:", "", "  Local runtimes"]
    for pid, cat in catalog.local_runtimes():
        state = ""
        if not offline:
            state = "(running)" if _probe_local(cat) else "(not reachable)"
        port = cat["endpoint"].rsplit(":", 1)[-1].split("/")[0]
        lines.append(f"    {mark(pid):>2} {pid:<12} {cat['display']:<24} :{port}  {state}")
    lines.append("")
    lines.append("  EU-hosted")
    for pid, cat in catalog.eu_hosted():
        host = cat["endpoint"].split("//")[1].split("/")[0]
        lines.append(f"    {mark(pid):>2} {pid:<12} {cat['display']:<24} {host}  ({cat['residency_note']})")
    lines.append("")
    lines.append("  OAA gateways")
    for pid, cat in catalog.gateways():
        lines.append(f"    {mark(pid):>2} {pid:<12} {cat['display']:<24} (any operator, or your own)")
        lines.append(f"       {cat['notes']}")
    lines.append("")
    lines.append("  Hosted")
    for pid, cat in catalog.hosted_providers():
        if cat.get("residency") == "eu":
            continue
        host = cat["endpoint"].split("//")[1].split("/")[0]
        lines.append(f"    {mark(pid):>2} {pid:<12} {cat['display']:<24} {host}")
        lines.append(f"       {cat['notes']}")
    lines.append("")
    lines.append("  Add one: /provider add <name> [model]   Remove: /provider rm <name>")
    ctx.status("\n".join(lines), "")


def remove_provider(name: str, ctx) -> None:
    preset_id = catalog.canonical_name(name)
    if preset_id is None:
        ctx.status(f"unknown provider '{name}'", "error")
        return
    cfg = app.load_wolfgang_config()
    before = list(cfg.get("custom_models") or [])
    kept = [cm for cm in before if cm.get("preset") != preset_id]
    removed = len(before) - len(kept)
    if not removed:
        ctx.status(f"no models from preset '{preset_id}' configured", "")
        return
    cfg["custom_models"] = kept
    app.save_wolfgang_config(cfg)
    cat = catalog.get(name)
    msg = f"✓ removed {removed} model(s) from preset '{preset_id}'"
    if cat and cat["kind"] == "hosted":
        msg += (f"\n  the {cat['secret_name']} secret was kept — delete it with: "
                f"wolfgang secrets rm {cat['secret_name']}")
    ctx.status(msg, "success")
