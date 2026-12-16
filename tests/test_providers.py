"""Provider abstraction + router (generic — custom models route to OpenAI-compat).
Provider-specific routing lives in that provider's own plugin tests."""
import wolfgang.plugins.openai_compat as _oai
from wolfgang.engine.providers.router import select_provider
from wolfgang.plugins.openai_compat.provider import OpenAICompatProvider

# Providers register via their plugins; ensure the OpenAI-compat one is present.
_oai.register()


def test_router_selects_openai_for_custom_model():
    assert isinstance(
        select_provider(is_custom=True, use_agent=True, is_agent_compat=True),
        OpenAICompatProvider,
    )


def test_route_inference_routes_custom_model_to_openai_backend(app_mod, monkeypatch):
    captured = {}

    def fake_openai(messages, system_prompt, stream_callback=None, cancel_flag=None, render_queue=None):
        captured["hit"] = "openai"
        return {"content": [], "usage": {}, "stop_reason": "end_turn"}

    monkeypatch.setattr(app_mod, "is_custom_model", lambda *a, **k: True)
    monkeypatch.setattr(app_mod, "call_openai_compatible", fake_openai)

    app_mod.route_inference([{"role": "user", "content": "hi"}], "sys")
    assert captured.get("hit") == "openai"
