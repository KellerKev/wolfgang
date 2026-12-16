"""Cross-App Access (XAA / ID-JAG) client broker for Wolfgang.

Runs the two-hop OAuth flow so the agent obtains an IdP-governed, scoped access token for a resource
(malgra, an MCP/SMCP server, …) on behalf of a user:

  1. token-exchange at the IdP: user id_token  ->  ID-JAG (audience=<resource AS>)
  2. jwt-bearer redeem at the resource's token endpoint: ID-JAG  ->  access token

Config is a per-target dict (`xaa` block on a custom model / mcp.json / smcp.json server):
  { token_url, client_id, audience, resource_token_url, scope?,
    id_token? | (idp_login_url + user) }   # dev id_token source

Import-guarded + cached. Used by the malgra channel (bearer), the SMCP client (auth token), and as an
MCP `auth_header_provider`.
"""
from __future__ import annotations

import logging
import os
import time
from typing import Optional
from urllib.parse import urlsplit

log = logging.getLogger("wolfgang")

try:
    import requests
except Exception:  # pragma: no cover
    requests = None

_TE = "urn:ietf:params:oauth:grant-type:token-exchange"
_ID_JAG = "urn:ietf:params:oauth:token-type:id-jag"
_ID_TOKEN = "urn:ietf:params:oauth:token-type:id_token"
_JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"

_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}

# (audience, user) -> (access_token, expires_epoch)
_CACHE: dict[tuple, tuple] = {}


def _truthy(v) -> bool:
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def _require_https(url: str) -> str:
    """Reject http:// to non-loopback hosts; loopback http is allowed for dev."""
    parts = urlsplit(url)
    if parts.scheme == "http":
        host = (parts.hostname or "").lower()
        if host not in _LOOPBACK_HOSTS:
            raise Exception(
                f"xaa endpoint must use https (got http to a non-local host): {url}")
    return url


def _check_status(resp, what: str):
    """Raise a clear auth error on a non-2xx response before we read .json()[...]."""
    try:
        resp.raise_for_status()
    except Exception as e:
        text = ""
        try:
            text = resp.text
        except Exception:  # pragma: no cover
            pass
        raise Exception(f"xaa {what} failed (HTTP {getattr(resp, 'status_code', '?')}): {text}") from e


def _id_token(cfg: dict) -> str:
    """Obtain the user's OIDC id_token (dev: a static token, or a mock-IdP /login)."""
    static = cfg.get("id_token")
    if static:
        if _truthy(os.environ.get("WOLFGANG_ALLOW_STATIC_ID_TOKEN", "")):
            return static
        log.warning(
            "ignoring static xaa id_token; set WOLFGANG_ALLOW_STATIC_ID_TOKEN=1 to allow")
    login, user = cfg.get("idp_login_url"), cfg.get("user")
    if login and user:
        # A login that asks for a user name and nothing else is a development stand-in for an
        # identity provider, not one. It runs only when asked for explicitly.
        if not _truthy(os.environ.get("WOLFGANG_ALLOW_MOCK_IDP_LOGIN", "")):
            raise RuntimeError(
                "xaa: idp_login_url + user is a development login without credentials; "
                "set WOLFGANG_ALLOW_MOCK_IDP_LOGIN=1 to use it, or supply the user's id_token")
        resp = requests.post(_require_https(login), json={"user": user}, timeout=15)
        _check_status(resp, "idp login")
        return resp.json()["id_token"]
    if static:
        # A static token was provided but gating disallowed it and no IdP path exists.
        return ""
    raise RuntimeError("xaa: provide id_token or (idp_login_url + user)")


def get_access_token(cfg: dict, *, force: bool = False) -> str:
    """Return a resource access token for `cfg`, running the XAA chain (cached per audience+user)."""
    if requests is None:
        raise RuntimeError("xaa requires the requests package")
    key = (cfg.get("audience"), cfg.get("user") or "static")
    now = int(time.time())
    if not force:
        hit = _CACHE.get(key)
        if hit and hit[1] - 30 > now:
            return hit[0]
    id_token = _id_token(cfg)
    te_resp = requests.post(_require_https(cfg["token_url"]), data={
        "grant_type": _TE, "requested_token_type": _ID_JAG,
        "subject_token": id_token, "subject_token_type": _ID_TOKEN,
        "audience": cfg["audience"], "client_id": cfg.get("client_id", "agent"),
        "scope": cfg.get("scope", "")}, timeout=15)
    _check_status(te_resp, "token exchange")
    idjag = te_resp.json()["access_token"]
    resp = requests.post(_require_https(cfg["resource_token_url"]),
                         data={"grant_type": _JWT_BEARER, "assertion": idjag}, timeout=15)
    _check_status(resp, "jwt-bearer redeem")
    body = resp.json()
    at = body["access_token"]
    _CACHE[key] = (at, now + int(body.get("expires_in", 300)))
    return at


def bearer(cfg: dict) -> str:
    """Convenience: the `Authorization` value for HTTP resources, or "" on failure."""
    try:
        return f"Bearer {get_access_token(cfg)}"
    except Exception as e:  # pragma: no cover
        log.warning("xaa token failed: %s", e)
        return ""


def mcp_auth_header_provider(servers_xaa: dict):
    """Build an MCP `auth_header_provider`: map of server_name -> xaa cfg. Returns headers per server."""
    def provider(server_name: str) -> dict:
        cfg = servers_xaa.get(server_name)
        if not cfg:
            return {}
        b = bearer(cfg)
        return {"Authorization": b} if b else {}
    return provider
