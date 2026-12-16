"""OpenAI-compatible provider: local (Ollama/LM Studio/vLLM), hosted OpenAI- or
Anthropic-compatible endpoints, malgra, and plugin-authed hosted endpoints."""
from __future__ import annotations

from wolfgang.core.registry import ToolRegistry
from wolfgang.engine.providers.base import Provider
from wolfgang.engine.tools.schemas import build_openai_schema


class OpenAICompatProvider(Provider):
    name = "openai_compat"

    def generate(self, messages, system_prompt, *, stream_callback=None,
                 cancel_flag=None, render_queue=None):
        from wolfgang import app
        return app.call_openai_compatible(
            messages, system_prompt, stream_callback,
            cancel_flag=cancel_flag, render_queue=render_queue,
        )

    def tool_schema(self, registry: ToolRegistry, *, tool_gate=None, mcp_specs=None):
        # OpenAI function-calling shape; MCP tools are folded in by the caller.
        return build_openai_schema(registry, tool_gate=tool_gate)
