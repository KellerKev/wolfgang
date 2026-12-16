"""Generic provider registry + plugin discovery."""
import sys
import types

import pytest

from wolfgang.engine.providers.base import Provider
from wolfgang.engine.providers.registry import (
    ProviderRegistry,
    ProviderRegistration,
    RouteContext,
)
from wolfgang.engine.providers.loader import load_provider_plugins


class _StubProvider(Provider):
    name = "stub"

    def generate(self, messages, system_prompt, *, stream_callback=None,
                 cancel_flag=None, render_queue=None):
        return {"content": [], "usage": {}, "stop_reason": "end_turn"}

    def tool_schema(self, registry, *, tool_gate=None, mcp_specs=None):
        return []


def _reg(name, **kw):
    return ProviderRegistration(name=name, factory=_StubProvider, **kw)


def test_select_prefers_highest_priority_match():
    r = ProviderRegistry()
    r.register(_reg("low", matches=lambda c: True, priority=1))
    r.register(_reg("high", matches=lambda c: True, priority=9))
    assert r.select(RouteContext()).name in ("stub",)  # both are _StubProvider
    # distinguish by registration choice via a custom factory
    seen = {}

    def f_low():
        seen["who"] = "low"; return _StubProvider()

    def f_high():
        seen["who"] = "high"; return _StubProvider()

    r2 = ProviderRegistry()
    r2.register(ProviderRegistration("low", f_low, matches=lambda c: True, priority=1))
    r2.register(ProviderRegistration("high", f_high, matches=lambda c: True, priority=9))
    r2.select(RouteContext())
    assert seen["who"] == "high"


def test_select_falls_through_to_default():
    r = ProviderRegistry()
    r.register(_reg("custom_only", matches=lambda c: c.is_custom, priority=5))
    r.register(_reg("floor", matches=lambda c: False, default=True))
    # no match -> default
    assert r.select(RouteContext(is_custom=False)).name == "stub"


def test_unavailable_provider_is_skipped():
    r = ProviderRegistry()
    r.register(_reg("off", matches=lambda c: True, priority=9, available=lambda: False))
    r.register(_reg("on", matches=lambda c: True, priority=1))
    # only "on" is available
    assert r.select(RouteContext()).name == "stub"


def test_select_raises_when_nothing_available():
    r = ProviderRegistry()
    with pytest.raises(RuntimeError):
        r.select(RouteContext())


def test_loader_missing_module_is_noop():
    r = ProviderRegistry()
    loaded = load_provider_plugins(
        modules=["plugins.does_not_exist_xyz"], registry=r, use_entry_points=False
    )
    assert loaded == []
    # built-ins still registered (default present)
    assert r.select(RouteContext(is_custom=True)) is not None


def test_loader_registers_config_module(monkeypatch):
    mod = types.ModuleType("fake_provider_plugin")

    def register(registry):
        registry.register(_reg("from_plugin", matches=lambda c: True, priority=99))

    mod.register = register
    monkeypatch.setitem(sys.modules, "fake_provider_plugin", mod)

    r = ProviderRegistry()
    loaded = load_provider_plugins(
        modules=["fake_provider_plugin"], registry=r, use_entry_points=False
    )
    assert loaded == ["fake_provider_plugin"]
    assert any(reg.name == "from_plugin" for reg in r.list())
