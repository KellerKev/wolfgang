"""Ollama / local OpenAI-compatible backend plugin.

Contributes local-model detection and a transport classifier so core carries no
hardcoded "ollama"/localhost knowledge. The wire protocol is the shared
OpenAI-compatible engine in plugins/openai_compat — this plugin only classifies
and discovers; it adds no inference body of its own.
"""
from __future__ import annotations

_LOCAL_HOSTS = ("localhost", "127.0.0.1", "0.0.0.0", "::1")


def detect_ollama_models(base="http://localhost:11434"):
    """List locally-available Ollama model tags, or [] if Ollama isn't running."""
    from wolfgang import app
    if not app.requests:
        return []
    try:
        r = app.requests.get(f"{base}/api/tags", timeout=2)
        if r.status_code == 200:
            return [m.get("name") for m in (r.json().get("models") or []) if m.get("name")]
    except Exception:
        pass
    return []


def classify_transport(cm, backend, endpoint_host):
    """Local Ollama / localhost OpenAI-compatible servers -> 'local_ollama'."""
    host_only = (endpoint_host or "").split(":")[0]
    if backend in ("ollama", "local") or host_only in _LOCAL_HOSTS:
        return "local_ollama"
    return None


def register(host=None) -> None:
    if host is not None and hasattr(host, "add_transport_classifier"):
        host.add_transport_classifier(classify_transport)
