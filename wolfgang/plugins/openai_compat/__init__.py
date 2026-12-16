"""OpenAI-compatible inference plugin (local / OpenAI / Anthropic / malgra).

This is the default/floor provider: it needs no special SDK (just requests), so it
registers itself as the registry default. The engine ships no built-in providers —
this plugin is what makes a plugin-only core able to do inference.
"""
from __future__ import annotations

from wolfgang.plugins.openai_compat.provider import OpenAICompatProvider
from wolfgang.plugins.openai_compat.inference import (  # re-exported for app shims
    call_openai_compatible,
    _call_openai_streaming,
    _consume_openai_stream,
    parse_openai_response,
)


def register(host=None) -> None:
    """Register the OpenAI-compatible provider as the registry default/floor.
    Accepts a PluginHost (new) or a ProviderRegistry / None (legacy)."""
    from wolfgang.engine.providers.registry import PROVIDER_REGISTRY, ProviderRegistration

    if host is None:
        reg = PROVIDER_REGISTRY
    elif hasattr(host, "providers"):
        reg = host.providers
    else:
        reg = host

    reg.register(ProviderRegistration(
        name="openai_compat",
        factory=OpenAICompatProvider,
        matches=lambda ctx: ctx.is_custom,
        priority=0,
        default=True,
    ))


__all__ = [
    "OpenAICompatProvider",
    "call_openai_compatible",
    "_call_openai_streaming",
    "_consume_openai_stream",
    "parse_openai_response",
    "register",
]
