"""The guard's configuration: one TOML file, secrets only from the environment.

    guard_id = "acme-guard"                 # registered with the gateway's control plane; the token's `sub`
    audience = ["gateway.example.com"]      # Malgra's literal audience list (first one is used)
    listen   = "127.0.0.1:8790"             # loopback only: reached through the tunnel agent
    key_file = "~/.wolfgang/guard/guard_key.pem"
    private_threshold = "confidential"      # privacy at/above this -> labels.private = true
    on_model_error = "refuse"               # "refuse" (503) | "deterministic" (patterns only)
    inbound_token_env = ""                  # optional: require "Authorization: Bearer $VAR"
    gateway_pubkey = ""                     # the gateway's instance key: only requests it signed are served

    tenants_file = ""                       # hosted guard only: per-account models (guard/tenants.py)

    [upstream]                              # the customer's own model
    api = "openai"                          # "openai" (/chat/completions) | "anthropic" (/messages)
    base_url = "http://127.0.0.1:11434/v1"
    api_key_env = ""                        # e.g. "GUARD_UPSTREAM_KEY"
    evaluate_model = "llama3.1:8b"          # judges requests
    answer_model = "llama3.1:8b"            # answers private requests
    timeout_s = 30
"""
from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

PRIVACY = ["public", "internal", "confidential", "restricted"]
APIS = ("openai", "anthropic")

EXAMPLE = '''# Wolfgang guard service — the customer's own AI check (wolfgang guard serve --config THIS)
guard_id = "{guard_id}"
audience = ["gateway.example.com"]
listen = "127.0.0.1:8790"
key_file = "{key_file}"
private_threshold = "confidential"
on_model_error = "refuse"
inbound_token_env = ""

[upstream]
base_url = "http://127.0.0.1:11434/v1"
api_key_env = ""
evaluate_model = "llama3.1:8b"
answer_model = "llama3.1:8b"
timeout_s = 30
'''


@dataclass
class Upstream:
    base_url: str
    evaluate_model: str
    answer_model: str
    api_key_env: str = ""
    timeout_s: float = 30.0
    api: str = "openai"             # "openai" | "anthropic"
    api_key_value: str = ""         # a hosted guard's per-account key (tenants file), never logged
    public_only: bool = False       # a customer-given URL: refuse private and loopback addresses

    @property
    def api_key(self) -> str:
        if self.api_key_value:
            return self.api_key_value
        return os.environ.get(self.api_key_env, "") if self.api_key_env else ""


@dataclass
class GuardConfig:
    guard_id: str
    audience: list
    key_file: str
    upstream: Upstream
    listen: str = "127.0.0.1:8790"
    private_threshold: str = "confidential"
    on_model_error: str = "refuse"
    inbound_token_env: str = ""
    max_chars: int = 12000          # one model call judges at most this much text
    max_chunks: int = 6             # longer requests are judged in windows, up to this many
    tenants_file: str = ""          # hosted guard: per-account models and keys (guard/tenants.py)
    # The gateway's instance key(s), hex ed25519: when set, every request must carry the gateway's
    # signature (OAA specs/11 §7) and anything else is refused. Several keys: during a rotation.
    gateway_pubkeys: list = field(default_factory=list)
    extra: dict = field(default_factory=dict)

    @property
    def inbound_token(self) -> str:
        return os.environ.get(self.inbound_token_env, "") if self.inbound_token_env else ""

    def host_port(self) -> tuple[str, int]:
        host, _, port = self.listen.rpartition(":")
        return (host or "127.0.0.1"), int(port)


def load(path) -> GuardConfig:
    raw = tomllib.loads(Path(path).expanduser().read_text())
    up = raw.get("upstream") or {}
    for k in ("base_url", "evaluate_model", "answer_model"):
        if not up.get(k):
            raise ValueError(f"[upstream] {k} is required")
    if not raw.get("guard_id"):
        raise ValueError("guard_id is required")
    if not raw.get("key_file"):
        raise ValueError("key_file is required")
    thr = raw.get("private_threshold", "confidential")
    if thr not in PRIVACY:
        raise ValueError(f"private_threshold must be one of {PRIVACY}")
    mode = raw.get("on_model_error", "refuse")
    if mode not in ("refuse", "deterministic"):
        raise ValueError('on_model_error must be "refuse" or "deterministic"')
    api = str(up.get("api") or "openai")
    if api not in APIS:
        raise ValueError(f"[upstream] api must be one of {APIS}")
    aud = raw.get("audience") or []
    return GuardConfig(
        guard_id=str(raw["guard_id"]),
        audience=[str(a) for a in (aud if isinstance(aud, list) else [aud])],
        key_file=str(raw["key_file"]),
        upstream=Upstream(base_url=str(up["base_url"]).rstrip("/"),
                          evaluate_model=str(up["evaluate_model"]),
                          answer_model=str(up["answer_model"]),
                          api_key_env=str(up.get("api_key_env") or ""),
                          timeout_s=float(up.get("timeout_s") or 30), api=api),
        listen=str(raw.get("listen", "127.0.0.1:8790")),
        private_threshold=thr,
        on_model_error=mode,
        inbound_token_env=str(raw.get("inbound_token_env") or ""),
        max_chars=int(raw.get("max_chars", 12000)),
        max_chunks=int(raw.get("max_chunks", 6)),
        tenants_file=str(raw.get("tenants_file") or ""),
        gateway_pubkeys=_gateway_keys(raw.get("gateway_pubkey")),
    )


def _gateway_keys(value) -> list:
    keys = value if isinstance(value, list) else ([value] if value else [])
    out = []
    for k in keys:
        k = str(k).strip().lower()
        if len(k) != 64 or any(c not in "0123456789abcdef" for c in k):
            raise ValueError("gateway_pubkey must be the gateway's instance key: 64 hex characters (or a list of them)")
        out.append(k)
    return out
