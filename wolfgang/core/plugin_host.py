"""Unified plugin host + discovery.

A plugin ("bundle") is a package exposing ``register(host)``. Through the host it
can contribute *any of*: inference providers, skills, and MCP servers — so the
core stays small and capabilities live in plugins.

``PluginHost`` is the single registration surface. It also delegates ``register``
to the provider registry, so legacy provider plugins written against the old
``register(registry)`` contract (which call ``registry.register(ProviderRegistration(...))``)
keep working unchanged when handed a host.

Discovery is graceful: a missing or broken plugin is logged and skipped, never
blocking boot. Sources: an explicit module list (config ``[plugins] modules``,
alias ``[providers] modules``), a ``plugins/*`` directory scan, and entry points.
"""
from __future__ import annotations

import importlib
import logging
import pkgutil
from dataclasses import dataclass, field
from pathlib import Path

from wolfgang.engine.providers.registry import (
    PROVIDER_REGISTRY,
    ProviderRegistration,
    ProviderRegistry,
)

log = logging.getLogger("wolfgang")

ENTRY_POINT_GROUPS = ("wolfgang.providers", "wolfgang.plugins")


@dataclass
class PluginHost:
    """Registration surfaces handed to each plugin's ``register(host)``.

    Every surface is generic — core never names a specific plugin. All have inert
    defaults so an absent plugin yields no contribution (graceful degradation).
    """

    providers: ProviderRegistry = field(default_factory=lambda: PROVIDER_REGISTRY)
    # (path, location) pairs fed to the skills loader (core.skills.load_skills_from_paths)
    skill_paths: list[tuple[str, str]] = field(default_factory=list)
    # name -> server config, merged into the MCP manager's server map
    mcp_servers: dict[str, dict] = field(default_factory=dict)

    # Lazy config sources — re-read each load so env/monkeypatching apply. Each
    # callable returns its contribution at config-assembly time.
    skill_path_sources: list = field(default_factory=list)   # () -> [(path, location), ...]
    mcp_server_sources: list = field(default_factory=list)   # () -> {name: cfg}
    permission_sources: list = field(default_factory=list)   # () -> permissions dict
    permissions_write_path_source = None                     # () -> Path | None
    mcp_auth_header_provider = None                          # (server_name) -> {header: val}

    # Tool ownership / gating
    tool_owners: list = field(default_factory=list)          # [(frozenset[names], is_active())]
    plan_blocked_tools: set = field(default_factory=set)
    server_tool_map: dict = field(default_factory=dict)      # our_name -> server_name
    server_name_map: dict = field(default_factory=dict)      # server_name -> our_local_name
    tool_specs: dict = field(default_factory=dict)           # name -> (desc, params, fn)

    # Prompt / session
    session_context_providers: list = field(default_factory=list)   # (model) -> str
    prompt_fragment_providers: list = field(default_factory=list)   # () -> str
    # Sandbox posture evidence for attestations (e.g. the malgra plugin folds
    # this into the X-Malgra-Attestation `env` claim). Each () -> dict | None.
    sandbox_evidence_providers: list = field(default_factory=list)

    # Model metadata (additive merges into app's base lookups)
    model_display_names: dict = field(default_factory=dict)
    model_rest_unavailable: set = field(default_factory=set)
    model_agent_compatible: set = field(default_factory=set)
    model_rest_tool_prefixes: list = field(default_factory=list)

    transport_classifiers: list = field(default_factory=list)  # (cm, backend, host) -> str|None
    embedding_resolvers: list = field(default_factory=list)     # (memory_cfg, auto) -> tuple|None
    # Embedding-provider name aliases a plugin owns; core blanks an unclaimed one
    # so it degrades to auto-detection instead of failing.
    embedding_aliases: set = field(default_factory=set)

    connection_manager: object = None        # opaque; the plugin's state owner
    connection_provider: object = None        # opaque; the TUI connection-UI provider

    # CLI/REPL slash-commands contributed by plugins: name -> (handler, help, aliases)
    cli_commands: dict = field(default_factory=dict)
    # Argparse contributors and post-parse handlers
    cli_arg_providers: list = field(default_factory=list)   # (parser) -> None
    post_arg_handlers: list = field(default_factory=list)    # (args) -> None
    # Model-list sources for the picker (each returns a list of model ids)
    model_source_providers: list = field(default_factory=list)
    # Substrings the picker treats as selectable chat models (plugins extend)
    model_chat_filter: list = field(default_factory=list)
    # Lifecycle hooks
    startup_hooks: list = field(default_factory=list)        # (ctx) -> bool (False aborts)
    # Session-begin observers, fired once per interactive session by both UIs
    # (unlike startup_hooks, which only the CLI runs and which can abort boot).
    session_start_hooks: list = field(default_factory=list)  # () -> None
    # (local_name, args) -> (error_str | None, args) — deny/modify gate, runs
    # before the permission gate. Unlike other hook lists, verdicts propagate.
    pre_tool_hooks: list = field(default_factory=list)
    post_tool_hooks: list = field(default_factory=list)      # (local_name, args) -> None (pre-dispatch)
    post_tool_result_hooks: list = field(default_factory=list)  # (local_name, args, result) -> None
    shutdown_hooks: list = field(default_factory=list)       # () -> None (session end)
    model_change_hooks: list = field(default_factory=list)   # (model_name) -> None
    onboarding_providers: list = field(default_factory=list) # () -> status str | None
    help_sections: list = field(default_factory=list)        # () -> str
    input_transforms: list = field(default_factory=list)     # (text) -> text (preprocess user input)
    connection_status_provider = None                        # () -> (label, needs_connection)
    request_profile_provider = None                          # (model) -> {"profile","display"} | None
    # Authorization header for a custom-model request, contributed by a plugin
    # (e.g. a hosted backend's token exchange). (cm, backend, endpoint, host) -> str|None
    request_auth_providers: list = field(default_factory=list)
    # Tool-capability overrides for custom models, contributed by a plugin (e.g. a
    # backend that can't tool-call). (cm, backend, transport) -> bool|None
    tool_capability_providers: list = field(default_factory=list)

    # --- inference providers ---
    def register_provider(self, reg: ProviderRegistration) -> None:
        self.providers.register(reg)

    def register(self, reg: ProviderRegistration) -> None:
        """Back-compat alias so legacy ``register(registry)`` plugins work when
        passed a host (they call ``host.register(ProviderRegistration(...))``)."""
        self.providers.register(reg)

    # --- skills ---
    def add_skill_path(self, path, *, location: str = "plugin") -> None:
        self.skill_paths.append((str(path), location))

    def add_skill_dir(self, base, *, location: str = "plugin") -> None:
        """Contribute a skills root. The loader scans ``base`` for SKILL.md and,
        if absent, for ``base/*/SKILL.md``."""
        self.add_skill_path(base, location=location)

    def add_skill_path_source(self, fn) -> None:
        self.skill_path_sources.append(fn)

    # --- mcp servers ---
    def add_mcp_server(self, name: str, config: dict) -> None:
        self.mcp_servers[str(name)] = dict(config)

    def add_mcp_server_source(self, fn) -> None:
        self.mcp_server_sources.append(fn)

    def set_mcp_auth_header_provider(self, fn) -> None:
        self.mcp_auth_header_provider = fn

    # --- permissions ---
    def add_permission_source(self, fn) -> None:
        self.permission_sources.append(fn)

    def set_permissions_write_path_source(self, fn) -> None:
        self.permissions_write_path_source = fn

    # --- tools / gating ---
    def add_tool_owner(self, names, is_active) -> None:
        self.tool_owners.append((frozenset(names), is_active))

    def add_plan_blocked_tools(self, names) -> None:
        self.plan_blocked_tools |= set(names)

    def add_server_tool_map(self, m) -> None:
        self.server_tool_map.update(m)

    def add_server_name_map(self, m) -> None:
        self.server_name_map.update(m)

    def add_tool(self, name, desc, params, fn) -> None:
        self.tool_specs[name] = (desc, params, fn)

    # --- prompt / session ---
    def add_session_context_provider(self, fn) -> None:
        self.session_context_providers.append(fn)

    def add_prompt_fragment_provider(self, fn) -> None:
        self.prompt_fragment_providers.append(fn)

    def session_context(self, model_name=None) -> str:
        parts = []
        for fn in self.session_context_providers:
            try:
                s = fn(model_name)
            except Exception:
                s = ""
            if s:
                parts.append(s)
        return "\n".join(parts)

    def prompt_fragments(self) -> str:
        out = []
        for fn in self.prompt_fragment_providers:
            try:
                s = fn()
            except Exception:
                s = ""
            if s:
                out.append(s)
        return "".join(out)

    # --- model metadata ---
    def add_model_metadata(self, *, display_names=None, rest_unavailable=None,
                           agent_compatible=None, rest_tool_prefixes=None) -> None:
        if display_names:
            self.model_display_names.update(display_names)
        if rest_unavailable:
            self.model_rest_unavailable |= set(rest_unavailable)
        if agent_compatible:
            self.model_agent_compatible |= set(agent_compatible)
        if rest_tool_prefixes:
            self.model_rest_tool_prefixes += list(rest_tool_prefixes)

    def add_transport_classifier(self, fn) -> None:
        self.transport_classifiers.append(fn)

    def classify_transport(self, cm, backend, endpoint_host):
        for fn in self.transport_classifiers:
            try:
                r = fn(cm, backend, endpoint_host)
            except Exception:
                r = None
            if r:
                return r
        return None

    def add_embedding_resolver(self, fn) -> None:
        self.embedding_resolvers.append(fn)

    def add_embedding_aliases(self, names) -> None:
        self.embedding_aliases.update(names)

    # --- connection (state owner + TUI provider) ---
    def set_connection_manager(self, mgr) -> None:
        self.connection_manager = mgr

    def set_connection_provider(self, p) -> None:
        self.connection_provider = p

    # --- CLI / REPL commands ---
    def add_cli_command(self, name, handler, *, help="", aliases=()) -> None:
        entry = (handler, help, tuple(aliases))
        self.cli_commands[name] = entry
        for a in aliases:
            self.cli_commands[a] = entry

    def dispatch_cli_command(self, raw: str, ctx) -> bool:
        """If a plugin owns the first token of ``raw``, run it and return True."""
        s = (raw or "").strip()
        if not s.startswith("/"):
            return False
        parts = s[1:].split(None, 1)
        name = parts[0] if parts else ""
        args = parts[1] if len(parts) > 1 else ""
        entry = self.cli_commands.get(name)
        if entry is None:
            return False
        try:
            entry[0](args, ctx)
        except Exception as e:
            try:
                ctx.status(f"error: {e}", "error")
            except Exception:
                pass
        return True

    def help_text(self) -> str:
        out = []
        for fn in self.help_sections:
            try:
                s = fn()
            except Exception:
                s = ""
            if s:
                out.append(s)
        return "\n".join(out)

    # --- CLI args ---
    def add_cli_args(self, fn) -> None:
        self.cli_arg_providers.append(fn)

    def apply_cli_arg_setup(self, parser) -> None:
        for fn in self.cli_arg_providers:
            try:
                fn(parser)
            except Exception:
                pass

    def add_post_arg_handler(self, fn) -> None:
        self.post_arg_handlers.append(fn)

    def apply_post_args(self, args) -> None:
        for fn in self.post_arg_handlers:
            try:
                fn(args)
            except Exception:
                pass

    # --- model sources ---
    def add_model_source(self, fn) -> None:
        self.model_source_providers.append(fn)

    def available_models(self) -> list:
        out = []
        for fn in self.model_source_providers:
            try:
                out += list(fn() or [])
            except Exception:
                pass
        return out

    # --- lifecycle ---
    def add_startup_hook(self, fn) -> None:
        self.startup_hooks.append(fn)

    def run_startup(self, ctx) -> bool:
        for fn in self.startup_hooks:
            try:
                if fn(ctx) is False:
                    return False
            except Exception:
                pass
        return True

    def add_sandbox_evidence_provider(self, fn) -> None:
        self.sandbox_evidence_providers.append(fn)

    def sandbox_evidence(self) -> dict:
        """Merged sandbox posture evidence from all providers (exception-guarded,
        same idiom as prompt_fragments). Empty dict when not sandboxed."""
        out: dict = {}
        for fn in self.sandbox_evidence_providers:
            try:
                contribution = fn()
            except Exception:
                continue
            if isinstance(contribution, dict):
                out.update(contribution)
        return out

    def add_session_start_hook(self, fn) -> None:
        self.session_start_hooks.append(fn)

    def run_session_start(self) -> None:
        for fn in self.session_start_hooks:
            try:
                fn()
            except Exception:
                pass

    def add_pre_tool_hook(self, fn) -> None:
        self.pre_tool_hooks.append(fn)

    def run_pre_tool(self, local_name, args):
        """Run pre-tool gates. Returns ``(error_str | None, args)``.

        The first hook returning an error string denies the call (verdicts are
        NOT swallowed, unlike the other runners); hooks may also replace ``args``
        (modify), and later hooks see the modified args. A hook that raises is
        skipped — a broken hook must not brick the agent.
        """
        for fn in self.pre_tool_hooks:
            try:
                err, new_args = fn(local_name, args)
            except Exception:
                continue
            if err is not None:
                return err, args
            if new_args is not None:
                args = new_args
        return None, args

    def add_post_tool_hook(self, fn) -> None:
        self.post_tool_hooks.append(fn)

    def run_post_tool(self, local_name, args) -> None:
        for fn in self.post_tool_hooks:
            try:
                fn(local_name, args)
            except Exception:
                pass

    def add_post_tool_result_hook(self, fn) -> None:
        self.post_tool_result_hooks.append(fn)

    def run_post_tool_result(self, local_name, args, result) -> None:
        """Post-result observers (fire after dispatch with the tool result).

        Distinct from ``post_tool_hooks``, which fire pre-dispatch during arg
        prep — keeping the lists separate avoids double-firing legacy hooks."""
        for fn in self.post_tool_result_hooks:
            try:
                fn(local_name, args, result)
            except Exception:
                pass

    def add_shutdown_hook(self, fn) -> None:
        self.shutdown_hooks.append(fn)

    def run_shutdown(self) -> None:
        for fn in self.shutdown_hooks:
            try:
                fn()
            except Exception:
                pass

    def add_model_change_hook(self, fn) -> None:
        self.model_change_hooks.append(fn)

    def run_model_change(self, model_name) -> None:
        for fn in self.model_change_hooks:
            try:
                fn(model_name)
            except Exception:
                pass

    def add_onboarding_provider(self, fn) -> None:
        self.onboarding_providers.append(fn)

    def add_help_section(self, fn) -> None:
        self.help_sections.append(fn)

    def add_input_transform(self, fn) -> None:
        self.input_transforms.append(fn)

    def apply_input_transforms(self, text):
        for fn in self.input_transforms:
            try:
                text = fn(text)
            except Exception:
                pass
        return text

    # --- connection status / request profile ---
    def set_connection_status_provider(self, fn) -> None:
        self.connection_status_provider = fn

    def connection_status(self):
        fn = self.connection_status_provider
        try:
            return fn() if fn else (None, False)
        except Exception:
            return (None, False)

    def set_request_profile_provider(self, fn) -> None:
        self.request_profile_provider = fn

    def add_request_auth_provider(self, fn) -> None:
        self.request_auth_providers.append(fn)

    def request_auth_header(self, cm, backend, endpoint, endpoint_host):
        """First plugin-provided Authorization header value for this request, or None."""
        for fn in self.request_auth_providers:
            try:
                h = fn(cm, backend, endpoint, endpoint_host)
            except Exception:
                h = None
            if h:
                return h
        return None

    def add_tool_capability_provider(self, fn) -> None:
        self.tool_capability_providers.append(fn)

    def tool_capability(self, cm, backend, transport):
        """First plugin tool-capability decision for a custom model, or None (no opinion)."""
        for fn in self.tool_capability_providers:
            try:
                r = fn(cm, backend, transport)
            except Exception:
                r = None
            if r is not None:
                return r
        return None


def _dispatch_register(module, host: PluginHost) -> bool:
    fn = getattr(module, "register", None)
    if not callable(fn):
        return False
    fn(host)
    return True


def discover_plugins(
    host: PluginHost | None = None,
    *,
    modules: list[str] | None = None,
    scan_package: str | None = "wolfgang.plugins",
    use_entry_points: bool = False,
) -> tuple[PluginHost, list[str]]:
    """Discover and register plugins into ``host``. Returns (host, loaded_names).

    Order: explicit ``modules`` → directory scan of ``scan_package`` → entry points.
    Each source is import-guarded; failures are logged and skipped.

    Entry-point discovery is OFF by default: it would auto-load *any* installed
    package registered under the wolfgang entry-point groups, i.e. run third-party
    code at startup (a supply-chain risk). Opt in explicitly with
    ``use_entry_points=True`` (or a config flag) if you trust your environment.
    """
    if host is None:
        host = PluginHost()
    loaded: list[str] = []

    def _try(name: str, importer) -> None:
        try:
            module = importer()
        except Exception as e:
            log.info("plugin %r unavailable: %s", name, e)
            return
        try:
            if _dispatch_register(module, host) and name not in loaded:
                loaded.append(name)
        except Exception as e:
            log.warning("plugin %r failed to register: %s", name, e)

    for mod_path in modules or []:
        _try(mod_path, lambda m=mod_path: importlib.import_module(m))

    if scan_package:
        for mod_path in _iter_subpackages(scan_package):
            _try(mod_path, lambda m=mod_path: importlib.import_module(m))

    if use_entry_points:
        for ep_name, ep in _iter_entry_points():
            def _load(e=ep):
                mod = e.load()
                return mod
            _try(ep_name, _load)

    return host, loaded


def _iter_subpackages(package: str) -> list[str]:
    """Fully-qualified names of subpackages of ``package`` (e.g. plugins.<name>)."""
    try:
        pkg = importlib.import_module(package)
    except Exception as e:
        log.info("plugin package %r not importable: %s", package, e)
        return []
    out: list[str] = []
    for info in pkgutil.iter_modules(getattr(pkg, "__path__", [])):
        if info.ispkg:
            out.append(f"{package}.{info.name}")
    return sorted(out)


def _iter_entry_points():
    try:
        from importlib.metadata import entry_points
        eps = entry_points()
    except Exception as e:
        log.info("entry-point discovery unavailable: %s", e)
        return []
    found = []
    for group in ENTRY_POINT_GROUPS:
        try:
            selected = (eps.select(group=group)
                        if hasattr(eps, "select") else eps.get(group, []))
        except Exception:
            selected = []
        for ep in selected:
            found.append((ep.name, ep))
    return found
