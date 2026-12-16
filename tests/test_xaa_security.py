"""Security hardening tests for the XAA OAuth client (fully offline).

We monkeypatch the module-level `requests` with a fake recorder so no network
is touched. These tests lock in three guarantees:

  (a) the static dev id_token is ignored unless WOLFGANG_ALLOW_STATIC_ID_TOKEN
      is truthy (the IdP-login path is used instead);
  (b) an http:// token endpoint to a non-loopback host is rejected;
  (c) a non-200 token-exchange response raises a clear error, not a KeyError.
"""
import pytest

from wolfgang.plugins import xaa


# --- fake requests -----------------------------------------------------------

class FakeResp:
    def __init__(self, payload, status=200):
        self._payload = payload
        self.status_code = status
        self.text = "" if isinstance(payload, dict) else str(payload)

    def json(self):
        if not isinstance(self._payload, dict):
            raise ValueError("no json")
        return self._payload

    def raise_for_status(self):
        if not (200 <= self.status_code < 300):
            raise Exception(f"HTTP {self.status_code}")


class FakeRequests:
    """Records POSTs and replays queued responses keyed by URL substring."""

    def __init__(self):
        self.calls = []           # list of (url, kwargs)
        self.routes = []          # list of (substr, FakeResp)

    def route(self, substr, resp):
        self.routes.append((substr, resp))
        return self

    def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        for substr, resp in self.routes:
            if substr in url:
                return resp
        return FakeResp({"access_token": "tok", "id_token": "idtok", "expires_in": 300})


@pytest.fixture
def fake(monkeypatch):
    fr = FakeRequests()
    monkeypatch.setattr(xaa, "requests", fr)
    # Start every test with a clean token cache.
    monkeypatch.setattr(xaa, "_CACHE", {}, raising=False)
    # Default: static id_token gating OFF.
    monkeypatch.delenv("WOLFGANG_ALLOW_STATIC_ID_TOKEN", raising=False)
    return fr


# --- (a) static id_token is gated -------------------------------------------

def test_static_id_token_ignored_without_env(fake, monkeypatch):
    """Without the env flag, a committed static id_token must NOT be used;
    the real IdP-login path supplies the subject token instead."""
    monkeypatch.delenv("WOLFGANG_ALLOW_STATIC_ID_TOKEN", raising=False)
    monkeypatch.setenv("WOLFGANG_ALLOW_MOCK_IDP_LOGIN", "1")
    fake.route("login", FakeResp({"id_token": "fresh-idp-token"}))
    fake.route("token", FakeResp({"access_token": "idjag"}))
    fake.route("resource", FakeResp({"access_token": "final", "expires_in": 300}))

    cfg = {
        "id_token": "STATIC-DEV-TOKEN",
        "idp_login_url": "https://idp.example/login",
        "user": "alice",
        "token_url": "https://as.example/token",
        "resource_token_url": "https://res.example/resource",
        "audience": "res",
    }
    out = xaa.get_access_token(cfg)
    assert out == "final"

    # The IdP login endpoint was called (static token was NOT short-circuited).
    assert any("login" in url for url, _ in fake.calls)
    # The token-exchange used the fresh IdP token, never the static dev token.
    te = next(kw for url, kw in fake.calls if "token" in url and "login" not in url)
    assert te["data"]["subject_token"] == "fresh-idp-token"
    assert te["data"]["subject_token"] != "STATIC-DEV-TOKEN"


def test_static_id_token_used_when_env_set(fake, monkeypatch):
    """With WOLFGANG_ALLOW_STATIC_ID_TOKEN=1, the static token is honored
    and no IdP-login call is made."""
    monkeypatch.setenv("WOLFGANG_ALLOW_STATIC_ID_TOKEN", "1")
    fake.route("token", FakeResp({"access_token": "idjag"}))
    fake.route("resource", FakeResp({"access_token": "final", "expires_in": 300}))

    cfg = {
        "id_token": "STATIC-DEV-TOKEN",
        "idp_login_url": "https://idp.example/login",
        "user": "alice",
        "token_url": "https://as.example/token",
        "resource_token_url": "https://res.example/resource",
        "audience": "res",
    }
    out = xaa.get_access_token(cfg)
    assert out == "final"
    assert not any("login" in url for url, _ in fake.calls)
    te = next(kw for url, kw in fake.calls if "token" in url and "login" not in url)
    assert te["data"]["subject_token"] == "STATIC-DEV-TOKEN"


def test_id_token_helper_returns_empty_when_gated_and_no_idp(fake, monkeypatch):
    """If only a static token is supplied and gating disallows it, _id_token
    returns "" rather than leaking the committed token."""
    monkeypatch.delenv("WOLFGANG_ALLOW_STATIC_ID_TOKEN", raising=False)
    assert xaa._id_token({"id_token": "STATIC-DEV-TOKEN"}) == ""


# --- (b) https enforcement ---------------------------------------------------

def test_http_non_loopback_token_url_raises(fake, monkeypatch):
    monkeypatch.setenv("WOLFGANG_ALLOW_STATIC_ID_TOKEN", "1")
    cfg = {
        "id_token": "STATIC-DEV-TOKEN",
        "token_url": "http://as.example/token",   # http to a public host
        "resource_token_url": "https://res.example/resource",
        "audience": "res",
    }
    with pytest.raises(Exception) as ei:
        xaa.get_access_token(cfg)
    assert "must use https" in str(ei.value)


def test_http_loopback_token_url_allowed(fake, monkeypatch):
    """http://localhost is fine for dev."""
    monkeypatch.setenv("WOLFGANG_ALLOW_STATIC_ID_TOKEN", "1")
    fake.route("token", FakeResp({"access_token": "idjag"}))
    fake.route("resource", FakeResp({"access_token": "final", "expires_in": 300}))
    cfg = {
        "id_token": "STATIC-DEV-TOKEN",
        "token_url": "http://localhost:8080/token",
        "resource_token_url": "http://127.0.0.1:9000/resource",
        "audience": "res",
    }
    assert xaa.get_access_token(cfg) == "final"


# --- (c) robust error handling ----------------------------------------------

def test_non_200_token_response_raises_clear_error(fake, monkeypatch):
    """A 401 from the token-exchange must raise a clear auth error, not a
    KeyError from .json()["access_token"]."""
    monkeypatch.setenv("WOLFGANG_ALLOW_STATIC_ID_TOKEN", "1")
    fake.route("token", FakeResp("unauthorized_client", status=401))
    cfg = {
        "id_token": "STATIC-DEV-TOKEN",
        "token_url": "https://as.example/token",
        "resource_token_url": "https://res.example/resource",
        "audience": "res",
    }
    with pytest.raises(Exception) as ei:
        xaa.get_access_token(cfg)
    msg = str(ei.value)
    assert not isinstance(ei.value, KeyError)
    assert "token exchange" in msg
    assert "401" in msg


def test_non_200_resource_response_raises_clear_error(fake, monkeypatch):
    monkeypatch.setenv("WOLFGANG_ALLOW_STATIC_ID_TOKEN", "1")
    fake.route("token", FakeResp({"access_token": "idjag"}))
    fake.route("resource", FakeResp("denied", status=403))
    cfg = {
        "id_token": "STATIC-DEV-TOKEN",
        "token_url": "https://as.example/token",
        "resource_token_url": "https://res.example/resource",
        "audience": "res",
    }
    with pytest.raises(Exception) as ei:
        xaa.get_access_token(cfg)
    assert "jwt-bearer redeem" in str(ei.value)
    assert "403" in str(ei.value)


def test_login_without_credentials_runs_only_when_asked_for(fake, monkeypatch):
    """`idp_login_url` + `user` posts a user name and nothing else: a development stand-in for
    an identity provider. Without WOLFGANG_ALLOW_MOCK_IDP_LOGIN it is refused before any call."""
    monkeypatch.delenv("WOLFGANG_ALLOW_STATIC_ID_TOKEN", raising=False)
    monkeypatch.delenv("WOLFGANG_ALLOW_MOCK_IDP_LOGIN", raising=False)
    fake.route("login", FakeResp({"id_token": "fresh-idp-token"}))
    cfg = {"idp_login_url": "https://idp.example/login", "user": "alice",
           "token_url": "https://as.example/token", "resource_token_url": "https://res.example/resource",
           "audience": "res-mock-gate"}
    with pytest.raises(RuntimeError, match="development login"):
        xaa.get_access_token(cfg, force=True)
    assert fake.calls == []
