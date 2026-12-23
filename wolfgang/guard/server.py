"""The guard's HTTP server: four routes, JSON in and out, never a request text in a log line."""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from wolfgang.core import oaa_headers as _hdr
from wolfgang.core.jcs import DuplicateKeyError, loads_strict

from . import answer, evaluate, sign, tenants
from .config import GuardConfig

log = logging.getLogger("wolfgang.guard")
MAX_BODY = 32 * 1024 * 1024
REQUEST_TAG = "oaa-guard-request-v1"
REQUEST_WINDOW_SECS = 300


def request_message(path: str, tenant: str, ts: str, nonce: str, body: bytes) -> bytes:
    """What the gateway signs for one request (OAA specs/11 §7)."""
    return "\n".join([REQUEST_TAG, path, tenant, ts, nonce, hashlib.sha256(body).hexdigest()]).encode()


class GatewayCheck:
    """The gateway's signature on a request: the pinned instance key, a time within five minutes,
    and a nonce not seen in that window. Returns None when the request is the gateway's, else why not."""

    def __init__(self, keys: list, started: float | None = None):
        self.keys = [k.lower() for k in keys]
        self._seen: dict = {}
        self._lock = threading.Lock()
        # The nonce record is in memory: a request signed before this process started may have been
        # served by the previous one, and nothing here could tell. Such a request is refused.
        self.started = int(time.time() if started is None else started)

    def check(self, path: str, headers, body: bytes, now: float | None = None) -> str | None:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        now = time.time() if now is None else now
        try:        # under the oaa- names or the earlier x-malgra- ones (OAA specs/00 §2.1)
            ts, nonce, sig, key, tenant = (_hdr.get(headers, n, "request") or "" for n in
                                           ("request-ts", "request-nonce", "request-sig", "request-key", "tenant"))
        except _hdr.HeaderConflict as e:
            return str(e)
        key = key.lower()
        if not (ts and nonce and sig):
            return "the request is not signed by the gateway"
        if key and key not in self.keys:
            return "the request is signed with a key that is not the gateway's"
        try:
            if abs(now - int(ts)) > REQUEST_WINDOW_SECS:
                return "the gateway's signature is too old or from the future"
            if int(ts) < self.started:
                return "the gateway signed this request before the guard started"
        except ValueError:
            return "the gateway's signature carries no valid time"
        msg = request_message(path, tenant, ts, nonce, body)
        for k in ([key] if key else self.keys):
            try:
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(k)).verify(bytes.fromhex(sig), msg)
                break
            except (InvalidSignature, ValueError):
                continue
        else:
            return "the gateway's signature does not verify"
        with self._lock:
            self._seen = {n: t for n, t in self._seen.items() if t > now}
            if nonce in self._seen:
                return "the gateway's signed request was replayed"
            # a signature dated up to the window ahead stays acceptable until ts + window
            self._seen[nonce] = max(now, int(ts)) + REQUEST_WINDOW_SECS
        return None


def make_handler(cfg: GuardConfig, private_pem: bytes):
    table = tenants.for_config(cfg)
    gateway = GatewayCheck(cfg.gateway_pubkeys) if cfg.gateway_pubkeys else None

    def for_request(headers) -> GuardConfig:
        # a hosted guard: the account Malgra names picks its own model and key
        if not table:
            return cfg
        try:
            tenant = _hdr.get(headers, "tenant", "request")
        except _hdr.HeaderConflict as e:
            refused = tenants.TenantRefused(str(e))
            refused.status = 400
            raise refused from None
        return table.resolve(cfg, tenant)

    class Handler(BaseHTTPRequestHandler):
        server_version = "wolfgang-guard"

        def log_message(self, fmt, *args):          # status lines only, no bodies
            log.info("%s %s", self.address_string(), fmt % args)

        def _send(self, status: int, payload: dict, headers: dict | None = None):
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _error(self, status: int, message: str):
            self._send(status, {"error": {"message": message, "type": "guard_error"}})

        def _authorised(self) -> bool:
            want = cfg.inbound_token
            if not want:
                return True
            got = self.headers.get("Authorization", "")
            return hmac.compare_digest(got, f"Bearer {want}")

        def _raw(self) -> bytes | None:
            n = int(self.headers.get("Content-Length") or 0)
            if n <= 0 or n > MAX_BODY:
                return None
            return self.rfile.read(n)

        @staticmethod
        def _json(raw):
            """The body, or None when it is not JSON. A body that repeats a key in one object is
            refused before anything reads it (OAA specs/00 §3): the guard and the model it asks
            could read different values. Raises DuplicateKeyError for that."""
            try:
                return loads_strict(raw) if raw is not None else None
            except DuplicateKeyError:
                raise
            except (ValueError, UnicodeDecodeError):
                return None

        def do_GET(self):
            if not self._authorised():
                return self._error(401, "missing or wrong bearer token")
            if self.path.split("?")[0] == "/v1/guard/health":
                try:
                    c = for_request(self.headers)
                except tenants.TenantRefused as exc:
                    return self._error(exc.status, str(exc))
                return self._send(200, answer.health(c, private_pem))
            self._error(404, "not found")

        def do_POST(self):
            if not self._authorised():
                return self._error(401, "missing or wrong bearer token")
            path = self.path.split("?")[0]
            raw = self._raw()
            if gateway is not None:
                why = gateway.check(path, self.headers, raw or b"")
                if why:
                    log.warning("guard: refused a request: %s", why)
                    return self._error(401, why)
            try:
                body = self._json(raw)
            except DuplicateKeyError:
                log.warning("guard: refused a request: duplicate_keys")
                return self._send(400, {"error": {"message": "the body repeats a key in one object",
                                                  "type": "request_rejected", "code": "duplicate_keys"}})
            if body is None:
                return self._error(400, "send a JSON body")
            try:
                c = for_request(self.headers)
                if path == "/v1/guard/evaluate":
                    req = body.get("request") if isinstance(body, dict) else None
                    return self._send(200, evaluate.evaluate(c, private_pem, req))
                if path == "/v1/chat/completions":
                    out, tok = answer.openai(c, private_pem, body)
                    return self._send(200, out, {"X-Guard-Attestation": tok})
                if path == "/v1/messages":
                    out, tok = answer.anthropic(c, private_pem, body)
                    return self._send(200, out, {"X-Guard-Attestation": tok})
            except tenants.TenantRefused as exc:
                return self._error(exc.status, str(exc))
            except (evaluate.EvaluateError, answer.AnswerError) as exc:
                return self._error(exc.status, str(exc))
            except Exception:  # noqa: BLE001 — never leak a traceback (or text) to the caller
                log.exception("guard: %s failed", path)
                return self._error(500, "the guard failed; see its log")
            self._error(404, "not found")

    return Handler


def serve(cfg: GuardConfig, private_pem: bytes) -> None:
    host, port = cfg.host_port()
    if host not in ("127.0.0.1", "localhost", "::1"):
        # Beyond this machine, anyone who can reach the port could have requests judged and
        # answers signed with the organisation's key. That needs a token.
        # A token alone proves only that the caller once saw it (OAA specs/11 §7): beyond loopback
        # the guard serves only requests the gateway signed.
        if not cfg.gateway_pubkeys:
            raise SystemExit(
                f"guard: listening on {host} needs the gateway's key: set gateway_pubkey to the "
                "gateway's instance key (then only requests the gateway signed are served), or listen "
                "on 127.0.0.1 and reach the guard through the tunnel agent")
        log.warning("guard: listening on %s — reach it only through the tunnel agent", host)
    httpd = ThreadingHTTPServer((host, port), make_handler(cfg, private_pem))
    log.info("guard %s listening on %s:%d (key %s)", cfg.guard_id, host, port,
             sign.fingerprint(sign.public_pem(private_pem)))
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()
