"""Third-party provider discovery via config modules and entry points."""
import sys
import types

from wolfgang.engine.providers.base import Provider
from wolfgang.engine.providers.registry import ProviderRegistry, ProviderRegistration, RouteContext
from wolfgang.engine.providers.loader import load_provider_plugins


class _ThirdPartyProvider(Provider):
    name = "third_party"

    def generate(self, messages, system_prompt, *, stream_callback=None,
                 cancel_flag=None, render_queue=None):
        return {"content": [], "usage": {}, "stop_reason": "end_turn"}

    def tool_schema(self, registry, *, tool_gate=None, mcp_specs=None):
        return []


def _make_plugin_module():
    mod = types.ModuleType("acme_provider_plugin")

    def register(registry):
        registry.register(ProviderRegistration(
            name="third_party",
            factory=_ThirdPartyProvider,
            matches=lambda ctx: ctx.model_name == "acme-1",
            priority=50,
        ))

    mod.register = register
    return mod


def test_config_module_discovery(monkeypatch):
    monkeypatch.setitem(sys.modules, "acme_provider_plugin", _make_plugin_module())
    r = ProviderRegistry()
    loaded = load_provider_plugins(
        modules=["acme_provider_plugin"], registry=r, use_entry_points=False
    )
    assert "acme_provider_plugin" in loaded
    prov = r.select(RouteContext(model_name="acme-1"))
    assert prov.name == "third_party"


def test_entry_point_discovery(monkeypatch):
    mod = _make_plugin_module()

    class _EP:
        name = "acme"

        def load(self):
            return mod

    class _EPs:
        def select(self, group):
            return [_EP()] if group == "wolfgang.providers" else []

    monkeypatch.setattr("importlib.metadata.entry_points", lambda: _EPs())
    r = ProviderRegistry()
    loaded = load_provider_plugins(modules=[], registry=r, use_entry_points=True)
    assert "acme" in loaded
    assert r.select(RouteContext(model_name="acme-1")).name == "third_party"


def test_broken_entry_point_does_not_block(monkeypatch):
    class _BadEP:
        name = "broken"

        def load(self):
            raise RuntimeError("boom")

    class _EPs:
        def select(self, group):
            return [_BadEP()]

    monkeypatch.setattr("importlib.metadata.entry_points", lambda: _EPs())
    r = ProviderRegistry()
    # Should not raise; built-ins still registered.
    load_provider_plugins(modules=[], registry=r, use_entry_points=True)
    assert r.select(RouteContext(is_custom=True)) is not None
