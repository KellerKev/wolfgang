"""Unified PluginHost + discover_plugins."""
import sys
import types

from wolfgang.engine.providers.base import Provider
from wolfgang.engine.providers.registry import ProviderRegistry, ProviderRegistration, RouteContext
from wolfgang.core.plugin_host import PluginHost, discover_plugins


class _StubProvider(Provider):
    name = "stub"

    def generate(self, messages, system_prompt, *, stream_callback=None,
                 cancel_flag=None, render_queue=None):
        return {"content": [], "usage": {}, "stop_reason": "end_turn"}

    def tool_schema(self, registry, *, tool_gate=None, mcp_specs=None):
        return []


def _host():
    return PluginHost(providers=ProviderRegistry())


def test_host_register_provider():
    h = _host()
    h.register_provider(ProviderRegistration("stub", _StubProvider,
                                             matches=lambda c: True, default=True))
    assert h.providers.select(RouteContext()).name == "stub"


def test_host_legacy_register_delegates():
    # Legacy register(registry) plugins call registry.register(...); host.register works.
    h = _host()
    h.register(ProviderRegistration("stub", _StubProvider, matches=lambda c: True, default=True))
    assert h.providers.select(RouteContext()).name == "stub"


def test_host_collects_skills_and_mcp():
    h = _host()
    h.add_skill_dir("/tmp/skills_a")
    h.add_skill_path("/tmp/skills_b", location="external")
    h.add_mcp_server("srv", {"type": "http", "url": "https://x"})
    assert ("/tmp/skills_a", "plugin") in h.skill_paths
    assert ("/tmp/skills_b", "external") in h.skill_paths
    assert h.mcp_servers["srv"]["url"] == "https://x"


def _bundle_module():
    mod = types.ModuleType("acme_bundle")

    def register(host):
        host.register_provider(ProviderRegistration(
            "acme", _StubProvider, matches=lambda c: c.model_name == "acme-1", priority=50))
        host.add_skill_dir("/opt/acme/skills")
        host.add_mcp_server("acme-mcp", {"type": "stdio", "command": "acme"})

    mod.register = register
    return mod


def test_discover_bundle_contributes_all_three(monkeypatch):
    monkeypatch.setitem(sys.modules, "acme_bundle", _bundle_module())
    host = PluginHost(providers=ProviderRegistry())
    host, loaded = discover_plugins(host, modules=["acme_bundle"],
                                    scan_package=None, use_entry_points=False)
    assert "acme_bundle" in loaded
    assert host.providers.select(RouteContext(model_name="acme-1")).name == "stub"
    assert ("/opt/acme/skills", "plugin") in host.skill_paths
    assert "acme-mcp" in host.mcp_servers


def test_discover_missing_module_is_noop():
    host = PluginHost(providers=ProviderRegistry())
    host, loaded = discover_plugins(host, modules=["does.not.exist"],
                                    scan_package=None, use_entry_points=False)
    assert loaded == []
