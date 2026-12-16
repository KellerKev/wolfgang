"""A hosted guard: per-account models from the tenants file (picked by x-malgra-tenant), an
unknown account refused, Anthropic-compatible upstreams, and customer URLs kept off private
addresses."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import jwt
import pytest
import requests

from wolfgang.guard import config, server, sign, tenants, upstream

AUD = "gateway.example.com"
VERDICT = {"privacy": "public", "security": "none", "intent": "question", "complexity": "low",
           "injection": False, "entities": []}


class Model:
    """One fake upstream speaking OpenAI or Anthropic; records which key and model it was asked with."""

    def __init__(self, api="openai"):
        self.api, self.seen = api, []
        m = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                m.seen.append({"path": self.path, "model": body.get("model"),
                               "auth": self.headers.get("Authorization") or self.headers.get("x-api-key"),
                               "system": body.get("system"), "body": body})
                last = body["messages"][-1]["content"]
                text = json.dumps(VERDICT) if "privacy and security check" in (last + str(body.get("system") or "")) else "the answer"
                if m.api == "anthropic":
                    out = {"id": "msg_1", "type": "message", "model": body["model"], "stop_reason": "end_turn",
                           "content": [{"type": "text", "text": text}],
                           "usage": {"input_tokens": 5, "output_tokens": 3}}
                else:
                    out = {"id": "x", "model": body["model"], "choices": [{"index": 0, "finish_reason": "stop",
                           "message": {"role": "assistant", "content": text}}]}
                raw = json.dumps(out).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}/v1"


@pytest.fixture
def hosted(tmp_path):
    base, oa, an = Model(), Model(), Model("anthropic")
    pub = sign.init_key(tmp_path / "k.pem")
    tf = tmp_path / "tenants.json"
    tf.write_text(json.dumps({
        "7": {"demo": True},
        "8": {"guard_id": "hosted-guard", "upstream": {
            "api": "openai", "base_url": oa.url, "api_key": "sk-acct-8", "evaluate_model": "scaleway/small",
            "answer_model": "scaleway/big", "public_only": False}},
        "9": {"guard_id": "provider-guard", "upstream": {
            "api": "anthropic", "base_url": an.url, "api_key": "sk-ant-9", "evaluate_model": "claude-x",
            "public_only": False}},
    }))
    cfg = config.GuardConfig(guard_id="demo-guard", audience=[AUD], key_file=str(tmp_path / "k.pem"),
                             upstream=config.Upstream(base_url=base.url, evaluate_model="demo-m", answer_model="demo-m"),
                             listen="127.0.0.1:0", tenants_file=str(tf))
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.make_handler(cfg, sign.load_private_key(cfg.key_file)))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield type("H", (), {"base": f"http://127.0.0.1:{httpd.server_address[1]}", "pub": pub,
                         "demo": base, "oa": oa, "an": an})
    for s in (httpd, base.httpd, oa.httpd, an.httpd):
        s.shutdown()


REQ = {"model": "x", "messages": [{"role": "user", "content": "What is the late fee?"}]}


def _eval(h, tenant):
    hdr = {"x-malgra-tenant": tenant} if tenant else {}
    return requests.post(h.base + "/v1/guard/evaluate", json={"request": REQ}, headers=hdr)


def test_each_account_is_judged_on_its_own_model(hosted):
    r = _eval(hosted, "8")
    assert r.status_code == 200
    assert jwt.decode(r.json()["attestation"], hosted.pub, algorithms=["RS256"], audience=AUD)["sub"] == "hosted-guard"
    assert hosted.oa.seen[-1]["model"] == "scaleway/small" and hosted.oa.seen[-1]["auth"] == "Bearer sk-acct-8"
    assert _eval(hosted, "7").status_code == 200 and hosted.demo.seen        # demo -> the guard's own model
    assert _eval(hosted, None).status_code == 200                            # no header -> own model


def test_an_account_without_an_entry_is_refused(hosted):
    r = _eval(hosted, "404")
    assert r.status_code == 403 and not hosted.oa.seen and not hosted.demo.seen


def test_an_anthropic_provider_is_spoken_to_in_its_own_api(hosted):
    assert _eval(hosted, "9").status_code == 200
    seen = hosted.an.seen[-1]
    assert seen["path"] == "/v1/messages" and seen["auth"] == "sk-ant-9" and seen["model"] == "claude-x"
    assert seen["body"]["max_tokens"] and all(m["role"] in ("user", "assistant") for m in seen["body"]["messages"])
    r = requests.post(hosted.base + "/v1/chat/completions", json=REQ, headers={"x-malgra-tenant": "9"})
    assert r.status_code == 200 and r.json()["choices"][0]["message"]["content"] == "the answer"
    claims = jwt.decode(r.headers["X-Guard-Attestation"], hosted.pub, algorithms=["RS256"], audience=AUD)
    assert claims["output_sha256"] == sign.sha256_of(r.json())


def test_health_reports_the_accounts_models(hosted):
    r = requests.get(hosted.base + "/v1/guard/health", headers={"x-malgra-tenant": "8"})
    assert r.json()["models"] == {"evaluate": "scaleway/small", "answer": "scaleway/big"}


@pytest.mark.parametrize("url", ["http://api.example.com/v1", "https://127.0.0.1/v1", "https://10.0.0.5/v1",
                                 "https://169.254.169.254/v1", "https://localhost/v1"])
def test_customer_urls_stay_off_private_addresses(url):
    with pytest.raises(upstream.UpstreamError):
        upstream.check_public(url)


def test_a_public_only_upstream_is_checked_before_any_call():
    up = config.Upstream(base_url="https://127.0.0.1:9/v1", evaluate_model="m", answer_model="m", public_only=True)
    with pytest.raises(upstream.UpstreamError):
        upstream.chat(up, REQ)


# --- the request goes to the address that was checked ---------------------------------------

def _resolves_to(monkeypatch, *ips):
    import socket
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, port, **kw: [
        (socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in ips])


def test_check_public_returns_the_checked_addresses(monkeypatch):
    _resolves_to(monkeypatch, "93.184.216.34", "2606:4700:4700::1111", "93.184.216.34")
    assert upstream.check_public("https://api.provider.example/v1") == ["93.184.216.34", "2606:4700:4700::1111"]
    # one private answer among public ones spoils the lot
    _resolves_to(monkeypatch, "93.184.216.34", "10.0.0.5")
    with pytest.raises(upstream.UpstreamError):
        upstream.check_public("https://api.provider.example/v1")


def test_a_customer_url_is_called_at_the_checked_address_only(monkeypatch):
    """The host name used to be resolved once for the check and again for the connection; the
    second answer could be a private address. Now the connection goes to a checked address,
    with TLS still naming and verifying the host."""
    from requests.adapters import HTTPAdapter
    sent = []

    def fake_send(self, request, **kw):
        sent.append((request.url, request.headers.get("Host"), getattr(self, "ip", None)))
        r = requests.Response()
        r.status_code, r._content = 200, json.dumps({"choices": [{"message": {"content": "ok"}}]}).encode()
        return r

    monkeypatch.setattr(HTTPAdapter, "send", fake_send)
    monkeypatch.setattr(upstream._local, "s", requests.Session(), raising=False)
    up = config.Upstream(base_url="https://api.provider.example:8443/v1", evaluate_model="m", answer_model="m",
                         public_only=True)
    _resolves_to(monkeypatch, "93.184.216.34")
    upstream.chat(up, REQ)
    assert sent[-1] == ("https://93.184.216.34:8443/v1/chat/completions", "api.provider.example:8443", "93.184.216.34")
    adapter = upstream._session().adapters["https://api.provider.example:8443/"]
    assert adapter.hostname == "api.provider.example"
    kw = adapter.poolmanager.connection_pool_kw
    assert kw["server_hostname"] == "api.provider.example" and kw["assert_hostname"] == "api.provider.example"

    # the same checked address again: the adapter (and its open connection) is kept
    upstream.chat(up, REQ)
    assert upstream._session().adapters["https://api.provider.example:8443/"] is adapter
    # the name now resolves elsewhere (still public): pinned anew to the address just checked
    _resolves_to(monkeypatch, "2606:4700:4700::1111")
    upstream.chat(up, REQ)
    assert sent[-1][0] == "https://[2606:4700:4700::1111]:8443/v1/chat/completions"
    # and when it resolves to a private address nothing is sent at all
    _resolves_to(monkeypatch, "10.0.0.5")
    before = len(sent)
    with pytest.raises(upstream.UpstreamError):
        upstream.chat(up, REQ)
    assert len(sent) == before

    # an operator's own upstream (not public_only) is called as configured
    own = config.Upstream(base_url="http://127.0.0.1:9/v1", evaluate_model="m", answer_model="m")
    upstream.chat(own, REQ)
    assert sent[-1][0] == "http://127.0.0.1:9/v1/chat/completions" and sent[-1][2] is None


def test_guard_beyond_loopback_needs_an_inbound_token(tmp_path, monkeypatch):
    """Beyond this machine, anyone who reached the port could have answers signed with the
    organisation's key; a token alone only proves the caller once saw it. Listening beyond loopback
    without the gateway's key pinned is refused at start (OAA specs/11 §7)."""
    def cfg(listen, token_env=""):
        return config.GuardConfig(guard_id="g", audience=[AUD], key_file=str(tmp_path / "k.pem"), listen=listen,
                                  upstream=config.Upstream(base_url="http://127.0.0.1:9/v1", evaluate_model="m",
                                                           answer_model="m"),
                                  inbound_token_env=token_env)
    sign.init_key(str(tmp_path / "k.pem"), bits=2048)
    pem = sign.load_private_key(str(tmp_path / "k.pem"))
    bound = []
    monkeypatch.setattr(server, "ThreadingHTTPServer", lambda addr, handler: bound.append(addr) or pytest.fail("stop"))
    with pytest.raises(SystemExit, match="gateway's key"):
        server.serve(cfg("0.0.0.0:47990"), pem)
    monkeypatch.setenv("GUARD_TOKEN", "s3cret")
    with pytest.raises(SystemExit, match="gateway's key"):
        server.serve(cfg("0.0.0.0:47990", "GUARD_TOKEN"), pem)       # a token alone is not enough
    assert bound == []
    with pytest.raises(BaseException, match="stop"):
        server.serve(cfg("127.0.0.1:47990"), pem)                    # loopback needs none
    assert bound == [("127.0.0.1", 47990)]


# --- the gateway signs its requests (OAA specs/11 §7) ----------------------------------------------

def _gateway_signed(gw_key, path, tenant, body: bytes, ts=None, nonce=None):
    from cryptography.hazmat.primitives import serialization
    ts = str(int(ts if ts is not None else __import__("time").time()))
    nonce = nonce or __import__("os").urandom(16).hex()
    sig = gw_key.sign(server.request_message(path, tenant, ts, nonce, body)).hex()
    pub = gw_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    return {"x-malgra-tenant": tenant, "x-malgra-request-ts": ts, "x-malgra-request-nonce": nonce,
            "x-malgra-request-sig": sig, "x-malgra-request-key": pub, "content-type": "application/json"}


def test_a_guard_that_pins_the_gateway_serves_only_what_the_gateway_signed(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    gw, impostor = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    gw_pub = gw.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    sign.init_key(str(tmp_path / "k.pem"), bits=2048)
    model = Model()
    cfg = config.GuardConfig(guard_id="g", audience=[AUD], key_file=str(tmp_path / "k.pem"), listen="127.0.0.1:0",
                             upstream=config.Upstream(base_url=model.url, evaluate_model="m", answer_model="m"),
                             gateway_pubkeys=[gw_pub])
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.make_handler(cfg, sign.load_private_key(cfg.key_file)))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    body = json.dumps({"request": REQ}).encode()
    post = lambda headers, data=body: requests.post(base + "/v1/guard/evaluate", data=data, headers=headers)

    ok = post(_gateway_signed(gw, "/v1/guard/evaluate", "5", body))
    assert ok.status_code == 200 and ok.json().get("attestation")
    refused = {
        "unsigned": post({"content-type": "application/json", "x-malgra-tenant": "5"}),
        "impostor": post(_gateway_signed(impostor, "/v1/guard/evaluate", "5", body)),
        "other tenant": post({**_gateway_signed(gw, "/v1/guard/evaluate", "5", body), "x-malgra-tenant": "6"}),
        "other body": post(_gateway_signed(gw, "/v1/guard/evaluate", "5", body), data=json.dumps({"request": {"x": 1}}).encode()),
        "other path": post(_gateway_signed(gw, "/v1/chat/completions", "5", body)),
        "stale": post(_gateway_signed(gw, "/v1/guard/evaluate", "5", body, ts=1_600_000_000)),
    }
    for what, r in refused.items():
        assert r.status_code == 401, what
    replay = _gateway_signed(gw, "/v1/guard/evaluate", "5", body)
    assert post(replay).status_code == 200
    assert post(replay).status_code == 401, "the same signed request twice"
    # beyond loopback, the gateway's key stands in for an inbound token
    bound = []
    srv = server.ThreadingHTTPServer
    try:
        server.ThreadingHTTPServer = lambda addr, handler: bound.append(addr) or pytest.fail("stop")
        with pytest.raises(BaseException, match="stop"):
            server.serve(config.GuardConfig(guard_id="g", audience=[AUD], key_file=cfg.key_file, listen="0.0.0.0:47990",
                                            upstream=cfg.upstream, gateway_pubkeys=[gw_pub]), sign.load_private_key(cfg.key_file))
    finally:
        server.ThreadingHTTPServer = srv
    assert bound == [("0.0.0.0", 47990)]
    httpd.shutdown()


def test_gateway_pubkey_config(tmp_path):
    p = tmp_path / "g.toml"
    base = 'guard_id = "g"\nkey_file = "k"\n[upstream]\nbase_url = "http://x"\nevaluate_model = "m"\nanswer_model = "m"\n'
    p.write_text('gateway_pubkey = "' + "AB" * 32 + '"\n' + base)
    assert config.load(p).gateway_pubkeys == ["ab" * 32]
    p.write_text('gateway_pubkey = ["' + "ab" * 32 + '", "' + "cd" * 32 + '"]\n' + base)
    assert len(config.load(p).gateway_pubkeys) == 2
    p.write_text('gateway_pubkey = "short"\n' + base)
    with pytest.raises(ValueError, match="64 hex"):
        config.load(p)
    p.write_text(base)
    assert config.load(p).gateway_pubkeys == []


def test_a_request_signed_before_the_guard_started_is_refused():
    """The guard remembers nonces in memory only: a request signed before it started may have been
    served by the previous process, so it is refused."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    import time
    gw = Ed25519PrivateKey.generate()
    pub = gw.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    body = b'{"request": {}}'
    now = time.time()
    check = server.GatewayCheck([pub], started=now)
    assert check.check("/v1/guard/evaluate", _gateway_signed(gw, "/v1/guard/evaluate", "5", body, ts=now - 30), body) \
        == "the gateway signed this request before the guard started"
    assert check.check("/v1/guard/evaluate", _gateway_signed(gw, "/v1/guard/evaluate", "5", body, ts=now + 1), body) is None
