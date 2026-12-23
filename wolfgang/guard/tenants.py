"""A hosted guard: one service, many accounts, each judged and answered by its own model.

An operator runs one guard with `tenants_file` set. Malgra (>= 1.22.0) names the
account on every call (`oaa-tenant`, earlier `x-malgra-tenant`), and the guard uses that account's entry:

    {"<tenant>": {"guard_id": "...",                     # optional, default: the guard's own id
                  "demo": true}                          # the guard's own [upstream] (demos)
     "<tenant>": {"upstream": {"api": "openai" | "anthropic", "base_url": "...", "api_key": "...",
                               "evaluate_model": "...", "answer_model": "...",
                               "public_only": true}}}    # a customer-given URL: public hosts only

A named tenant without an entry is refused: an account that chose its own provider must never be
judged on somebody else's model by accident. A call without the header (an older gateway, a
health probe) uses the guard's own [upstream]. The file is re-read when it changes; it holds
keys, so it is the operator's (mode 0600) and never logged.
"""
from __future__ import annotations

import dataclasses
import json
import os
import threading

from .config import APIS, GuardConfig, Upstream


class TenantRefused(RuntimeError):
    status = 403


class Tenants:
    def __init__(self, path: str):
        self.path = os.path.expanduser(path)
        self._lock = threading.Lock()
        self._mtime = None
        self._data: dict = {}

    def _load(self) -> dict:
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return {}
        with self._lock:
            if self._mtime != st.st_mtime_ns:
                with open(self.path, encoding="utf-8") as fh:
                    data = json.load(fh)
                self._data = data if isinstance(data, dict) else {}
                self._mtime = st.st_mtime_ns
            return self._data

    def resolve(self, cfg: GuardConfig, tenant: str | None) -> GuardConfig:
        if not tenant:
            return cfg
        entry = self._load().get(str(tenant))
        if not isinstance(entry, dict):
            raise TenantRefused("this guard does not serve that account")
        gid = str(entry.get("guard_id") or cfg.guard_id)
        if entry.get("demo"):
            return dataclasses.replace(cfg, guard_id=gid)
        up = entry.get("upstream") or {}
        api = str(up.get("api") or "openai")
        if api not in APIS or not up.get("base_url") or not up.get("evaluate_model"):
            raise TenantRefused("this account's model is not set up completely")
        return dataclasses.replace(cfg, guard_id=gid, upstream=Upstream(
            base_url=str(up["base_url"]).rstrip("/"),
            evaluate_model=str(up["evaluate_model"]),
            answer_model=str(up.get("answer_model") or up["evaluate_model"]),
            timeout_s=float(up.get("timeout_s") or cfg.upstream.timeout_s),
            api=api, api_key_value=str(up.get("api_key") or ""),
            public_only=bool(up.get("public_only", True))))


def for_config(cfg: GuardConfig):
    """The tenant table of a hosted guard, or None for a guard that serves one account."""
    return Tenants(cfg.tenants_file) if cfg.tenants_file else None
