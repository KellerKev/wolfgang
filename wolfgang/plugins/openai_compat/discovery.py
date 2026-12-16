"""OpenAI-compatible endpoint discovery: normalize a base URL, list a server's
models (/v1/models), and run --auto-discover into the config. Moved out of app.py;
core keeps thin delegators. Works for llama.cpp routers, vLLM, LM Studio, etc.
"""
from __future__ import annotations

from wolfgang import app


def normalize_openai_base(endpoint: str) -> str:
    """Normalize a user-given endpoint to the OpenAI base ending in /v1
    (e.g. http://host:8092 or http://host:8092/v1/chat/completions -> http://host:8092/v1)."""
    e = (endpoint or "").strip().rstrip("/")
    if not e:
        return ""
    if e.endswith("/chat/completions"):
        e = e[: -len("/chat/completions")]
    if not e.endswith("/v1") and not e.endswith("/openai"):
        e = e + "/v1"
    return e


def detect_openai_models(endpoint: str, headers: dict | None = None) -> list[str]:
    """List model ids from an OpenAI-compatible endpoint's /v1/models, or [].
    `headers` allows authenticated listings (hosted providers 401 without one)."""
    if not app.requests:
        return []
    base = normalize_openai_base(endpoint)
    if not base:
        return []
    for url in (f"{base}/models", f"{base.rsplit('/v1', 1)[0]}/models"):
        try:
            r = app.requests.get(url, timeout=4, headers=headers)
            if r.status_code == 200:
                data = r.json().get("data") or r.json().get("models") or []
                ids = [m.get("id") or m.get("name") for m in data if isinstance(m, dict)]
                return [str(i) for i in ids if i]
        except Exception:
            continue
    return []


def run_auto_discovery(endpoints: list[str]) -> int:
    """Query each OpenAI-compatible endpoint's /v1/models and (over)write the
    `[[auto_discovered_models]]` config block. Embedding models are recorded under
    `[auto_discover]` for memory, not added as chat models. Returns the count of
    chat models discovered. Nothing is hardcoded — endpoints come from the caller."""
    config = app.load_wolfgang_config()
    ad = config.get("auto_discover")
    if not isinstance(ad, dict):
        ad = {}
    saved = [str(e) for e in (ad.get("endpoints") or []) if e]
    for e in endpoints:
        nb = normalize_openai_base(e)
        if nb and nb not in saved:
            saved.append(nb)
    ad["endpoints"] = saved

    discovered: list[dict] = []
    seen: set[str] = set()
    for base in saved:
        for mid in detect_openai_models(base):
            low = mid.lower()
            if "embed" in low:
                ad["embedding_endpoint"] = base
                ad["embedding_model"] = mid
                continue
            if mid == "default" or mid in seen:
                continue
            seen.add(mid)
            discovered.append({
                "name": mid,
                "endpoint": base,
                "backend": "openai",
                "model_id": mid,
                # Suggested, honored tweaks — copy into [[custom_models]] to keep/edit.
                "temperature": 0.7,
                "max_tokens": 8192,
            })

    config["auto_discover"] = ad
    config["auto_discovered_models"] = discovered
    app.save_wolfgang_config(config)
    return len(discovered)
