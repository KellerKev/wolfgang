"""Sandbox profile files: ``~/.wolfgang/sandboxes/<name>.toml``.

A profile is either *concrete* (bound to one project directory) or a
*template* (``template = true`` — instantiated per-run with ``--project``).
``profile_sha256`` hashes the posture the profile is enforced as (OAA specs/05 §1), so the
in-container marker, the launcher voucher, and the gateway all refer to the same value.
"""
from __future__ import annotations

import re
import json
import os
from pathlib import Path

try:
    import tomllib
except ImportError:  # pragma: no cover - py<3.11
    import tomli as tomllib  # type: ignore

NETWORK_MODES = ("none", "proxy", "open")
PROXY_IMPLS = ("bundled",)   # the only egress proxy wired up

DEFAULTS = {
    "name": "",
    "template": False,
    "project": "",
    "network": {
        "mode": "none",
        "egress_allow": [],
        "publish": [],
        "proxy_impl": "bundled",
    },
    "filesystem": {
        "mounts_ro": [],
        "mounts_rw": [],
        "workdir": "/work",
    },
    "tools": {
        "disabled": [],
        "force_bypass_off": True,
    },
    "secrets": {
        "inject": [],
    },
    "limits": {
        "memory": "4g",
        "cpus": 2.0,
        "pids": 512,
    },
}


class ProfileError(Exception):
    pass


def sandboxes_dir() -> Path:
    home = Path(os.environ.get("WOLFGANG_HOME", "~/.wolfgang")).expanduser()
    return home / "sandboxes"


def profile_path(name: str) -> Path:
    return sandboxes_dir() / f"{name}.toml"


def _merge(defaults: dict, override: dict) -> dict:
    out = {}
    for key, dval in defaults.items():
        oval = override.get(key)
        if isinstance(dval, dict):
            out[key] = _merge(dval, oval if isinstance(oval, dict) else {})
        elif oval is None:
            out[key] = dval
        else:
            out[key] = oval
    return out


def validate(profile: dict) -> list[str]:
    """Return a list of validation errors (empty = valid)."""
    errors = []
    if not profile.get("name") or not str(profile["name"]).replace("-", "").replace("_", "").isalnum():
        errors.append("name: required; letters/digits/dashes/underscores only")
    net = profile.get("network", {})
    if net.get("mode") not in NETWORK_MODES:
        errors.append(f"network.mode: must be one of {NETWORK_MODES}")
    if net.get("proxy_impl") not in PROXY_IMPLS:
        errors.append(f"network.proxy_impl: must be \"bundled\" (the only egress proxy wired up)")
    if net.get("mode") != "proxy" and net.get("egress_allow"):
        errors.append("network.egress_allow: only meaningful with network.mode = 'proxy'")
    for spec in net.get("publish", []):
        parts = str(spec).split(":")
        if not (1 <= len(parts) <= 2 and all(p.isdigit() and 0 < int(p) < 65536 for p in parts)):
            errors.append(f"network.publish: bad port spec {spec!r} (want 'host:container' or 'port')")
    if not profile.get("template"):
        project = profile.get("project", "")
        if not project:
            errors.append("project: required for a concrete profile (or set template = true)")
        elif not Path(project).expanduser().is_dir():
            errors.append(f"project: directory does not exist: {project}")
    for field in ("mounts_ro", "mounts_rw"):
        for m in profile.get("filesystem", {}).get(field, []):
            if not Path(str(m)).expanduser().exists():
                errors.append(f"filesystem.{field}: path does not exist: {m}")
    limits = profile.get("limits", {})
    try:
        if float(limits.get("cpus", 1)) <= 0:
            errors.append("limits.cpus: must be > 0")
    except (TypeError, ValueError):
        errors.append("limits.cpus: must be a number")
    try:
        if int(limits.get("pids", 1)) <= 0:
            errors.append("limits.pids: must be > 0")
    except (TypeError, ValueError):
        errors.append("limits.pids: must be an integer")
    for name in profile.get("secrets", {}).get("inject", []):
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", str(name)):
            errors.append(f"secrets.inject: {name!r} cannot be an environment variable name "
                          "(ASCII letters, digits and _, not starting with a digit); store the "
                          "secret under such a name to inject it")
    return errors


def load_profile(name: str) -> dict:
    """Load, default-merge, and validate a profile by name."""
    path = profile_path(name)
    if not path.is_file():
        available = ", ".join(p["name"] for p in list_profiles()) or "none"
        raise ProfileError(f"no sandbox profile {name!r} at {path} (available: {available})")
    with open(path, "rb") as f:
        raw = tomllib.load(f)
    profile = _merge(DEFAULTS, raw)
    profile["name"] = raw.get("name") or name
    errors = validate(profile)
    if errors:
        raise ProfileError(f"invalid profile {name!r}:\n  " + "\n  ".join(errors))
    return profile


def list_profiles() -> list[dict]:
    """Summaries of all profile files (invalid ones flagged, not raised)."""
    out = []
    d = sandboxes_dir()
    if not d.is_dir():
        return out
    for path in sorted(d.glob("*.toml")):
        entry = {"name": path.stem, "path": str(path), "template": False, "valid": True, "error": ""}
        try:
            with open(path, "rb") as f:
                raw = tomllib.load(f)
            merged = _merge(DEFAULTS, raw)
            merged["name"] = raw.get("name") or path.stem
            entry["template"] = bool(merged.get("template"))
            entry["network_mode"] = merged.get("network", {}).get("mode")
            errs = validate(merged)
            if errs:
                entry["valid"] = False
                entry["error"] = "; ".join(errs)
        except Exception as e:
            entry["valid"] = False
            entry["error"] = str(e)
        out.append(entry)
    return out


def instantiate(template: dict, project: str) -> dict:
    """Bind a template profile to a concrete project directory."""
    if not template.get("template"):
        raise ProfileError(f"profile {template.get('name')!r} is not a template")
    project_dir = Path(project).expanduser().resolve()
    if not project_dir.is_dir():
        raise ProfileError(f"project directory does not exist: {project}")
    concrete = json.loads(json.dumps(template))  # deep copy
    concrete["template"] = False
    concrete["project"] = str(project_dir)
    errors = validate(concrete)
    if errors:
        raise ProfileError("instantiated profile invalid:\n  " + "\n  ".join(errors))
    return concrete


def profile_sha256(profile: dict) -> str:
    """The hash of the posture this profile is enforced as: canonical_sha256 of exactly its
    `profile`, `network_mode`, `egress`, `ingress` and `readonly` as the voucher states them
    (OAA specs/05 §1). The marker, the container's environment and the voucher's `config_hash`
    carry this one value, and a gateway can recompute it from the voucher body. Settings that the
    voucher does not state (mounts, limits, secrets) do not move it."""
    from wolfgang.sandbox import voucher
    return voucher.posture_hash(voucher.posture_of(profile))


def save_profile(profile: dict) -> Path:
    import tomli_w

    d = sandboxes_dir()
    d.mkdir(parents=True, exist_ok=True)
    path = profile_path(profile["name"])
    with open(path, "wb") as f:
        tomli_w.dump(profile, f)
    return path
