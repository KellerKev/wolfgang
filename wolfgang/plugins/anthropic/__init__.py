"""Anthropic-compatible backend plugin.

Contributes a transport classifier so core carries no hardcoded "anthropic"
knowledge. The wire protocol is the shared OpenAI-compatible engine in
plugins/openai_compat (which applies the anthropic-compat tweaks for this
transport); this plugin only classifies.
"""
from __future__ import annotations


def classify_transport(cm, backend, endpoint_host):
    """Anthropic-compatible endpoints -> 'anthropic_compat'."""
    if backend == "anthropic":
        return "anthropic_compat"
    return None


def register(host=None) -> None:
    if host is not None and hasattr(host, "add_transport_classifier"):
        host.add_transport_classifier(classify_transport)
