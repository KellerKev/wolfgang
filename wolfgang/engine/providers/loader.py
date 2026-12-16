"""Discover and register provider plugins.

Three layers, all import-guarded so a missing or broken plugin never blocks
boot (graceful degradation is the whole point):

  1. built-ins        — register_builtins() (the OpenAI-compat default/floor)
  2. config modules   — [providers] modules = ["plugins.my_provider", ...]
  3. entry points     — importlib.metadata group "wolfgang.providers"

Each config module / entry point must expose a ``register(registry)`` callable
that adds its ProviderRegistration(s). Failures are logged and skipped.
"""
from __future__ import annotations

import importlib
import logging

from wolfgang.engine.providers import PROVIDER_REGISTRY, register_builtins
from wolfgang.engine.providers.registry import ProviderRegistry

log = logging.getLogger("wolfgang")

ENTRY_POINT_GROUP = "wolfgang.providers"


def _call_register(module, registry: ProviderRegistry) -> bool:
    fn = getattr(module, "register", None)
    if not callable(fn):
        return False
    fn(registry)
    return True


def load_provider_plugins(
    *,
    modules: list[str] | None = None,
    registry: ProviderRegistry = PROVIDER_REGISTRY,
    use_entry_points: bool = False,  # off by default — see discover_plugins (supply-chain)
) -> list[str]:
    """Register built-ins, then config-declared modules, then entry points.

    Returns the names of modules/entry points that registered successfully.
    """
    register_builtins(registry)
    loaded: list[str] = []

    for mod_path in modules or []:
        try:
            module = importlib.import_module(mod_path)
        except Exception as e:  # ImportError or anything during import
            log.info("provider plugin %r unavailable: %s", mod_path, e)
            continue
        try:
            if _call_register(module, registry):
                loaded.append(mod_path)
        except Exception as e:
            log.warning("provider plugin %r failed to register: %s", mod_path, e)

    if use_entry_points:
        try:
            from importlib.metadata import entry_points
            eps = entry_points()
            # Python 3.12: select(group=...); older returns a dict-like.
            selected = (eps.select(group=ENTRY_POINT_GROUP)
                        if hasattr(eps, "select") else eps.get(ENTRY_POINT_GROUP, []))
        except Exception as e:
            log.info("entry-point discovery unavailable: %s", e)
            selected = []
        for ep in selected:
            try:
                module = ep.load()
            except Exception as e:
                log.warning("provider entry point %r failed to load: %s", ep.name, e)
                continue
            try:
                # An entry point may point at a module exposing register(...) or
                # directly at a register callable.
                if hasattr(module, "register"):
                    _call_register(module, registry)
                elif callable(module):
                    module(registry)
                else:
                    continue
                loaded.append(ep.name)
            except Exception as e:
                log.warning("provider entry point %r failed to register: %s", ep.name, e)

    return loaded
