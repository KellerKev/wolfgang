"""Native canonical SMCP client for Wolfgang (no external checkout needed).

smcp (github.com/KellerKev/smcp) is a WebSocket MCP variant with a Fernet-encrypted,
HMAC-signed envelope and a `handshake -> auth -> capability_discovery -> tool_invoke`
flow. malgra's `[smcp]` tool server speaks exactly this protocol.

`plugins/smcp_transport.py` prefers a user's path-imported `smcp_client.py`, but
falls back to this self-contained implementation when no checkout is present — so
malgra's smcp works out of the box. The wire format mirrors malgra's reference
malgra's `examples/smcp_probe.py` / `docs/CLIENT_INTEGRATION.md` §3 verbatim:

  master     = PBKDF2-HMAC-SHA256(secret_key, kdf_salt, 600000, 32)          (v3)
  cipher_key = HKDF-SHA256(master, info=b"malgra-tunnel-v3-cipher") -> Fernet
  mac_key    = HKDF-SHA256(master, info=b"malgra-tunnel-v3-mac")
  signature  = hex( HMAC-SHA256(mac_key, id + type + f"{secs}.0" + canonical(payload)) )
  envelope   = {id, type, timestamp: float(secs), payload, encrypted, signature}
  encrypted payload = {"encrypted_data": fernet.encrypt(json)}

This module exposes `SMCPClient` / `SMCPConfig` matching the interface the transport
drives (async connect/disconnect/invoke_tool + a `capabilities` dict), so it is a
drop-in for the canonical client. Everything is import-guarded.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
import urllib.parse
import uuid
from pathlib import Path
from typing import Any, Optional

# SMCP protocol version. v3.0 binds the HMAC signature to the canonical payload, requires the server to
# echo a client handshake nonce (mutual auth), and the server enforces replay protection.
PROTOCOL_VERSION = "3.0"


def _protocol_major(version: str) -> str:
    """MAJOR component of a ``"<major>.<minor>"`` protocol version string.

    Version negotiation compares MAJOR only (OAA specs/08): a future
    ``3.x`` interoperates with ``3.0`` while a different major (``2.x``/``4.x``)
    is rejected."""
    return str(version).split(".", 1)[0].strip()


log = logging.getLogger("wolfgang")

try:
    import websockets
    from cryptography.fernet import Fernet, InvalidToken
    HAS_SMCP = True
except Exception:  # pragma: no cover
    HAS_SMCP = False

    class InvalidToken(Exception):  # type: ignore[no-redef]
        """Fallback so callers can reference InvalidToken when cryptography is absent."""


# v3 key derivation (OAA specs/08 §2, vectors/smcp-v3.json):
#   master     = PBKDF2-HMAC-SHA256(secret, kdf_salt, 600_000, 32)
#   cipher_key = HKDF-SHA256(master, salt=None, info="malgra-tunnel-v3-cipher", 32)  -> Fernet
#   mac_key    = HKDF-SHA256(master, salt=None, info="malgra-tunnel-v3-mac",    32)  -> HMAC key
# The raw secret is never used as a key (v2's flaw); cipher/MAC keys are separated.
_PBKDF2_ITERS = 600_000
_DEFAULT_KDF_SALT = b"malgra-tunnel-v3"
_HKDF_INFO_CIPHER = b"malgra-tunnel-v3-cipher"
_HKDF_INFO_MAC = b"malgra-tunnel-v3-mac"

# Inbound replay protection: reject Fernet tokens whose embedded timestamp is older
# than this many seconds. Safe + unilateral — Fernet tokens carry a signed timestamp,
# so checking it on the client needs no server change and stays wire-compatible.
DEFAULT_MESSAGE_TTL = 120

_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]", ""}


def _is_loopback_host(host: str) -> bool:
    h = (host or "").strip().lower()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    return h in {"localhost", "127.0.0.1", "::1", ""} or h.startswith("127.")


def _warn_if_plaintext_remote(url: str) -> bool:
    """If `url` is plaintext ws:// to a non-loopback host, log a loud WARNING.

    Returns True when a warning was emitted. Never blocks (users may run trusted
    LANs) — wss:// and loopback ws:// are silent.
    """
    try:
        parsed = urllib.parse.urlparse(url)
    except Exception:
        return False
    if (parsed.scheme or "").lower() != "ws":
        return False
    if _is_loopback_host(parsed.hostname or ""):
        return False
    log.warning(
        "smcp: connecting over PLAINTEXT ws:// to remote host %r — the channel is "
        "unauthenticated and unencrypted in transit. Use wss:// for remote servers.",
        parsed.hostname or url,
    )
    return True


try:
    from . import _v4  # noqa: E402  (SMCP 4.0: the SMCP reference module, unchanged)
except ImportError:  # pragma: no cover - cryptography missing; HAS_SMCP is False then too
    _v4 = None


def _wolfgang_home() -> Path:
    try:
        from wolfgang import app  # WOLFGANG_HOME respects $WOLFGANG_HOME
        return Path(app.WOLFGANG_HOME)
    except Exception:
        return Path(os.environ.get("WOLFGANG_HOME", "~/.wolfgang")).expanduser()


def _host_of(url: str) -> str:
    from urllib.parse import urlparse
    p = urlparse(url)
    return f"{p.hostname or ''}:{p.port or (443 if p.scheme == 'wss' else 80)}"


def _identity():
    """Wolfgang's own SMCP 4.0 key (made on first use, readable by its owner only). A server that
    registered it knows this agent by it."""
    home = _wolfgang_home()
    home.mkdir(parents=True, exist_ok=True)
    return _v4.load_or_create_identity(str(home / "smcp_identity.key"))


def identity_public_key() -> str:
    """The public half of Wolfgang's SMCP 4.0 key, to register with a server."""
    return _v4.public_hex(_identity())


def _server_keys_path():
    return _wolfgang_home() / "smcp_server_keys.json"


def _remembered_server_key(host: str) -> str:
    try:
        return str(json.loads(_server_keys_path().read_text(encoding="utf-8")).get(host) or "")
    except FileNotFoundError:
        return ""
    except Exception as e:
        # a store that is there but unreadable must not turn into "nothing pinned"
        raise RuntimeError(f"smcp: cannot read {_server_keys_path()}: {e}") from e


def _pinned_keys(value) -> list:
    """The configured server key(s): one hex key, several separated by commas or spaces, or a list."""
    if isinstance(value, (list, tuple)):
        items = [str(v) for v in value]
    else:
        items = str(value or "").replace(",", " ").split()
    return [k.strip().lower() for k in items if k.strip()]


def _keys_document_url(server_url: str, keys_url: str = "") -> str:
    if keys_url:
        return keys_url
    p = urllib.parse.urlparse(server_url)
    scheme = "https" if p.scheme == "wss" else "http"
    return f"{scheme}://{p.netloc}/v1/instance-keys"


def keys_after_rotation(server_url: str, pinned: list, shown: str, keys_url: str = "") -> list:
    """The keys a server moved to after one of the `pinned` ones, oldest first, ending with the key
    it `shown` now, as far as its signed rotation records prove it (OAA specs/01 §7.1, 08 §9).
    Each `key_rotated` record is signed with the key before it, so the walk starts at a pinned key
    and takes nobody's word but its own. Empty when no such walk ends at `shown`, or the key
    document cannot be read. Never raises."""
    shown = (shown or "").lower()
    if not pinned or not shown:
        return []
    try:
        import requests
        from wolfgang.core.jcs import loads_strict
        from wolfgang.plugins.malgra import audit
        r = requests.get(_keys_document_url(server_url, keys_url), timeout=15, allow_redirects=False)
        if r.status_code != 200:
            return []
        doc = loads_strict(r.text)
        docs = list(doc["instances"].values()) if isinstance(doc, dict) and isinstance(doc.get("instances"), dict) \
            else [doc]
        for d in docs:
            if not isinstance(d, dict) or not isinstance(d.get("rotations"), list):
                continue
            try:
                rots = [audit.rotation_of(x) for x in d["rotations"]]
            except audit.AuditError as e:
                log.warning("smcp: a rotation record in the key document does not verify (%s)", e)
                continue
            for pin in pinned:
                try:
                    keys, _rots, at = audit.key_history(pin, rots)
                except audit.AuditError:
                    continue
                later = keys[at + 1:]
                if later and later[-1] == shown:
                    return later
    except Exception as e:  # noqa: BLE001 — not following is the safe answer
        log.info("smcp: the server's key rotations could not be followed (%s)", e)
    return []


def _remember_server_key(host: str, key: str) -> None:
    p = _server_keys_path()
    try:
        store = json.loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError:
        store = {}
    store[host] = key
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(store, indent=2), encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)


class SMCPConfig:
    """Plain config bag (mirrors the canonical SMCPConfig surface)."""

    def __init__(self) -> None:
        self.server_url: str = ""
        self.api_key: str = ""
        self.secret_key: str = ""
        self.kdf_salt: str = ""     # v3 per-deployment KDF salt (must match the server's kdf_salt)
        self.jwt_secret: str = ""   # server-side only; accepted but unused here
        self.node_id: str = ""
        self.mode: str = ""
        self.token: str = ""        # XAA access token; when set, auth uses {token} instead of {api_key}
        # Inbound replay protection: max age (seconds) of a server Fernet token before
        # the client rejects it. Client-side only; does not touch the wire protocol.
        self.message_ttl: int = DEFAULT_MESSAGE_TTL
        # SMCP 4.0: the server's identity key (hex). For Malgra it is the instance key
        # (GET /v1/attestation, "pubkey"). Set, or learned on a first 4.0 connection, it is the only
        # key accepted from that server, and version 3 is no longer spoken with it. Several keys may
        # be given, separated by commas (both keys during a rotation, OAA specs/08 §9). A server
        # that shows a later key is followed there when its signed rotation records lead to it.
        self.server_key: str = ""
        # Where the server's key document is (OAA specs/01 §7.1: {"current", "rotations"}). Empty:
        # the gateway's own GET /v1/instance-keys on the same host (https for wss://).
        self.keys_url: str = ""


def _derive_keys(secret: str, kdf_salt: str = ""):
    """v3: derive (Fernet cipher, mac_key bytes) from the shared secret + per-deployment salt.
    Runs a 600k-iteration PBKDF2 — call ONCE per connection, never per message."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    salt = kdf_salt.encode() if kdf_salt else _DEFAULT_KDF_SALT
    master = hashlib.pbkdf2_hmac("sha256", secret.encode(), salt, _PBKDF2_ITERS, dklen=32)
    cipher_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_HKDF_INFO_CIPHER).derive(master)
    mac_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_HKDF_INFO_MAC).derive(master)
    return Fernet(base64.urlsafe_b64encode(cipher_key)), mac_key


def _canonical(payload, *, ascii_escape: bool = False) -> str:
    """Canonical JSON of the wire payload for signing: sorted keys, compact separators, raw
    UTF-8 (OAA specs/00 §3, specs/08 §4). Matches malgra's serde_json, which never
    escapes non-ASCII. `ascii_escape=True` gives the `\\uXXXX` form some SMCP implementations
    sign, used only as a fallback when verifying."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=ascii_escape)


def _sign(mac_key: bytes, mid: str, mtype: str, ts_str: str, payload_canon: str) -> str:
    return hmac.new(mac_key, (mid + mtype + ts_str + payload_canon).encode(), hashlib.sha256).hexdigest()


def _ts_str(ts) -> str:
    f = float(ts)
    return f"{int(f)}.0" if f.is_integer() else str(f)


def _verify_sig(mac_key: bytes, env: dict) -> bool:
    """Verify a server envelope's payload-bound HMAC signature (proves the server holds the secret)."""
    mid, mtype = env.get("id", ""), env.get("type", "")
    ts, payload, got = _ts_str(env.get("timestamp", 0.0)), env.get("payload"), env.get("signature", "")
    if not isinstance(got, str) or not got:
        return False                        # unsigned (an SMCP 4.0 refusal, or not SMCP at all)
    if hmac.compare_digest(_sign(mac_key, mid, mtype, ts, _canonical(payload)), got):
        return True
    # Servers that escape non-ASCII (specs/08 §4) sign a different string; accept that form too.
    escaped = _canonical(payload, ascii_escape=True)
    return escaped != _canonical(payload) and hmac.compare_digest(_sign(mac_key, mid, mtype, ts, escaped), got)


def _envelope(mac_key: bytes, fernet, mtype: str, payload: dict, encrypt: bool) -> dict:
    mid, secs = str(uuid.uuid4()), int(time.time())
    pf = {"encrypted_data": fernet.encrypt(json.dumps(payload).encode()).decode()} if encrypt else payload
    sig = _sign(mac_key, mid, mtype, f"{secs}.0", _canonical(pf))
    return {"id": mid, "type": mtype, "timestamp": float(secs),
            "payload": pf, "encrypted": encrypt, "signature": sig}


def _decrypt(fernet, resp: dict, ttl: int | None = DEFAULT_MESSAGE_TTL):
    """Decrypt an inbound server envelope.

    `ttl` (seconds) bounds the age of the Fernet token embedded by the server:
    stale/replayed tokens are rejected. Pass `ttl=None` to disable the check.
    Raises InvalidToken on an expired/tampered token (callers surface this).
    """
    if resp.get("encrypted"):
        token = resp["payload"]["encrypted_data"].encode()
        if ttl is None:
            plaintext = fernet.decrypt(token)
        else:
            plaintext = fernet.decrypt(token, ttl=ttl)
        return json.loads(plaintext)
    return resp.get("payload")


class SMCPClient:
    """Canonical SMCP WebSocket client (Fernet + HMAC envelope)."""

    def __init__(self, config: SMCPConfig) -> None:
        self.config = config
        self.capabilities: dict = {}
        self._ws = None
        self._token = None
        self._fernet = None
        self._mac_key = b""
        self._seen_ids: dict = {}           # server message ids within the replay window
        self._session = None                # an SMCP 4.0 session (smcp_v4.Session)
        self._v4 = None                     # its handshake, for the client key proof

    # Seconds. SMCP's own default: an agent talks to servers on other machines, whose clocks may
    # differ more than a gateway's 60 seconds allow (specs/08 §5). Ids are remembered as long.
    REPLAY_WINDOW = 300

    def _check_replay(self, resp: dict) -> None:
        """The agent's side of replay protection, as the gateway applies it to what it receives:
        a server message must be recent, and its id must not have been seen within the window.
        A signed message recorded earlier and sent again is refused even before its token expires."""
        now = time.time()
        try:
            ts = float(resp.get("timestamp", 0.0))
        except (TypeError, ValueError):
            ts = 0.0
        if abs(now - ts) > self.REPLAY_WINDOW:
            raise RuntimeError(f"smcp: rejected server message (timestamp outside the {self.REPLAY_WINDOW}s window)")
        mid = str(resp.get("id") or "")
        if not mid:
            raise RuntimeError("smcp: rejected server message without an id")
        self._seen_ids = {m: t for m, t in self._seen_ids.items() if t > now - self.REPLAY_WINDOW}
        if mid in self._seen_ids:
            raise RuntimeError("smcp: rejected server message (replayed id)")
        self._seen_ids[mid] = now

    @property
    def _ttl(self) -> int:
        ttl = getattr(self.config, "message_ttl", DEFAULT_MESSAGE_TTL)
        try:
            return int(ttl)
        except (TypeError, ValueError):
            return DEFAULT_MESSAGE_TTL

    def _decrypt(self, resp: dict):
        """Decrypt a server reply, enforcing the inbound replay TTL with a clear error."""
        try:
            return _decrypt(self._fernet, resp, ttl=self._ttl)
        except InvalidToken as e:
            raise RuntimeError(
                f"smcp: rejected server message (expired or replayed beyond ttl={self._ttl}s): {e}"
            ) from e

    async def _rt4(self, mtype: str, payload: dict) -> tuple:
        """SMCP 4.0: seal, send, open the answer in its place: (type, payload)."""
        if self._session.send_seq == 0:
            payload = dict(payload, **self._v4.proof(self._session))     # our key, proven once
        await self._ws.send(json.dumps(self._session.wrap(mtype, payload)))
        resp = json.loads(await self._ws.recv())
        if isinstance(resp, dict) and resp.get("encrypted") is False:
            err = (resp.get("payload") or {}).get("error") if isinstance(resp.get("payload"), dict) else None
            raise RuntimeError(f"smcp: the server refused the message: {err}")
        try:
            _, rtype, out = self._session.unwrap(resp)
        except _v4.V4Error as e:
            raise RuntimeError(f"smcp: rejected server message ({e})") from e
        return rtype, out

    async def _connect_v4(self, url: str, pins) -> None:
        """SMCP 4.0 (OAA specs/08 profile version 2): the server proves its identity key over the
        handshake; with pinned keys nothing else is accepted, without one its key is remembered from
        now on. A server that shows a key it rotated to from a pinned one (its signed rotation
        records lead there, OAA specs/01 §7) is the same server: it is followed, and a key pinned on
        first use moves to the new key; a configured one gets a notice to update `server_key`."""
        import asyncio
        pins = _pinned_keys(pins)
        host = _host_of(url)
        hs = _v4.ClientHandshake(self.config.node_id or "wolfgang", identity=_identity())
        self._ws = await websockets.connect(url)
        await self._ws.send(json.dumps(_v4.plain_envelope("handshake", hs.hello())))
        reply = json.loads(await self._ws.recv())
        if not isinstance(reply, dict) or reply.get("type") != "handshake":
            err = (reply.get("payload") or {}).get("error") if isinstance(reply, dict) and isinstance(reply.get("payload"), dict) else reply
            hint = "" if pins else " (set secret_key to use version 3 with this server)"
            raise RuntimeError(f"smcp: the server did not accept SMCP 4.0: {err}{hint}")
        answer = reply.get("payload") if isinstance(reply.get("payload"), dict) else {}
        shown = str(answer.get("server_key") or "").lower()
        followed: list = []
        if pins and shown and shown not in pins:
            followed = await asyncio.to_thread(keys_after_rotation, url, pins, shown,
                                               getattr(self.config, "keys_url", "") or "")
        try:
            self._session = hs.finish(answer, pinned_server_keys=(pins + followed) if pins else None)
        except _v4.V4Error as e:
            raise RuntimeError(f"smcp: {e}") from e
        self._v4 = hs
        configured = _pinned_keys(getattr(self.config, "server_key", ""))
        if followed:
            if configured:
                log.warning("smcp: %s rotated its key (%d rotation(s) verified from the pinned key); set "
                            "server_key to the new key: %s", host, len(followed), self._session.server_key)
            else:
                log.info("smcp: %s rotated its key (%d rotation(s) verified from the pinned key); now "
                         "pinned: %s", host, len(followed), self._session.server_key)
                _remember_server_key(host, self._session.server_key)
        if not pins:
            log.warning("smcp: first SMCP 4.0 connection to %s; its key %s is pinned from now on", host,
                        self._session.server_key)
            _remember_server_key(host, self._session.server_key)
        auth_payload = ({"token": self.config.token} if self.config.token
                        else {"api_key": self.config.api_key} if self.config.api_key else {})
        rtype, auth = await self._rt4("auth", auth_payload)
        if rtype != "auth" or auth.get("status") != "success":
            raise RuntimeError(f"smcp auth failed: {auth.get('error') or auth}")
        self._token = auth.get("token")
        _, caps = await self._rt4("capability_discovery", {"token": self._token})
        self.capabilities = caps.get("capabilities", {}) if isinstance(caps, dict) else {}

    async def _rt(self, msg: dict) -> dict:
        await self._ws.send(json.dumps(msg))
        resp = json.loads(await self._ws.recv())
        # Mutual auth: every server message must carry a valid payload-bound signature.
        if not _verify_sig(self._mac_key, resp):
            if isinstance(resp, dict) and resp.get("type") == "error" and resp.get("signature") is None \
                    and isinstance(resp.get("payload"), dict):
                # unsigned, so not proof of anything, but worth showing: e.g. a gateway that now
                # requires SMCP 4.0 (then set server_key, the gateway's instance key)
                raise RuntimeError(f"smcp: server message signature invalid (mutual auth failed); the "
                                   f"unsigned reply says: {str(resp['payload'].get('error'))[:200]}")
            raise RuntimeError("smcp: server message signature invalid (mutual auth failed)")
        self._check_replay(resp)
        return resp

    async def connect(self) -> None:
        if not HAS_SMCP:
            raise RuntimeError("smcp native client requires websockets + cryptography")
        secret = self.config.secret_key
        url = self.config.server_url
        if not url:
            raise RuntimeError("smcp requires a server url (ws://…)")
        # Plaintext ws:// to a remote host is unauthenticated/unencrypted in transit. Refuse it unless
        # the user explicitly opts in (mirrors the malgra plugin's remote-http refusal), rather than
        # only warning — a typo'd ws:// otherwise connects a "secure" channel in cleartext.
        if _warn_if_plaintext_remote(url) and os.environ.get("WOLFGANG_ALLOW_PLAINTEXT_WS") not in ("1", "true", "yes"):
            raise RuntimeError(
                "smcp: refusing plaintext ws:// to a remote host. Use wss://, or set "
                "WOLFGANG_ALLOW_PLAINTEXT_WS=1 to override (trusted LAN only)."
            )
        # SMCP 4.0 with a configured or remembered server key (and then only 4.0), or when there is
        # no shared secret to speak version 3 with.
        pins = _pinned_keys(getattr(self.config, "server_key", "")) or _pinned_keys(_remembered_server_key(_host_of(url)))
        if pins or not secret:
            return await self._connect_v4(url, pins)
        # Weak shared secrets undermine the (fixed-salt) key derivation — warn so users pick a strong one.
        if len(secret) < 32:
            log.warning("smcp: secret_key is short (%d chars) — use a long random value (>=32 chars).", len(secret))
        self._fernet, self._mac_key = _derive_keys(secret, getattr(self.config, "kdf_salt", ""))
        mk = lambda t, p, e: _envelope(self._mac_key, self._fernet, t, p, e)

        self._ws = await websockets.connect(url)

        # v3 handshake: send a fresh nonce; the server echoes it in a signed, encrypted response.
        client_nonce = secrets.token_hex(16)
        r = await self._rt(mk("handshake", {"client_id": self.config.node_id or "wolfgang",
                                            "protocol_version": PROTOCOL_VERSION,
                                            "nonce": client_nonce}, False))
        if r.get("type") != "handshake":
            raise RuntimeError(f"smcp handshake failed: {r}")
        # Mutual auth: the signature was already verified in _rt; confirm the server answered THIS handshake
        # by echoing our nonce (rejects replayed/forged handshake responses).
        hs = self._decrypt(r)
        if not isinstance(hs, dict) or hs.get("client_nonce") != client_nonce:
            raise RuntimeError("smcp: server did not echo our handshake nonce (possible replay/MITM)")
        # Version negotiation by MAJOR component: reject a server on a genuinely incompatible
        # protocol (2.x/4.x) rather than proceeding into auth. A future 3.x still interoperates.
        server_version = str(hs.get("protocol_version", PROTOCOL_VERSION))
        if _protocol_major(server_version) != _protocol_major(PROTOCOL_VERSION):
            raise RuntimeError(
                f"smcp: server protocol version {server_version!r} is incompatible "
                f"(client requires major {_protocol_major(PROTOCOL_VERSION)})")

        # XAA: present an IdP-derived access token when configured; otherwise the api_key.
        auth_payload = {"token": self.config.token} if self.config.token else {"api_key": self.config.api_key or ""}
        auth = self._decrypt(await self._rt(mk("auth", auth_payload, True)))
        if not isinstance(auth, dict) or auth.get("status") != "success":
            raise RuntimeError(f"smcp auth failed: {auth}")
        self._token = auth.get("token")

        caps = self._decrypt(await self._rt(mk("capability_discovery", {"token": self._token}, True)))
        self.capabilities = (caps or {}).get("capabilities", {}) if isinstance(caps, dict) else {}

    async def invoke_tool(self, tool_name: str, **params) -> Any:
        if self._ws is None:
            raise RuntimeError("smcp client not connected")
        if self._session is not None:
            rtype, out = await self._rt4("tool_invoke", {"token": self._token, "tool_name": tool_name,
                                                          "parameters": params})
            if rtype == "error":
                raise RuntimeError(f"smcp tool error: {out.get('error')}")
            if out.get("tool_name") not in (None, tool_name):
                raise RuntimeError(f"smcp: the reply is for tool {out.get('tool_name')!r}, not {tool_name!r}")
            return out.get("result")
        msg = _envelope(self._mac_key, self._fernet, "tool_invoke",
                        {"token": self._token, "tool_name": tool_name, "parameters": params}, True)
        resp = await self._rt(msg)
        if resp.get("type") == "error":
            err = self._decrypt(resp)
            detail = err.get("error") if isinstance(err, dict) else err
            raise RuntimeError(f"smcp tool error: {detail}")
        out = self._decrypt(resp)
        return out.get("result") if isinstance(out, dict) else out

    async def federated_forward(self, target_node: str, task: dict, client_jwt: Optional[str] = None, *,
                                node_id: str = "", hmac_secret: Any = None,
                                private_key_pem: Any = None, context: Any = None,
                                scope: Optional[dict] = None, ttl: Optional[float] = None,
                                inbox: Any = None, reply_until: Optional[float] = None) -> Any:
        """Sender side of A2A federation: forward a client-authorized ``task`` to a
        downstream federation node over this connection, carrying the user's
        identity. Runs the ECDH key exchange, signs a delegation link and a
        forwarding proof (PS256 when a private key is given, else shared-secret
        HMAC), GCM-encrypts the request, and invokes ``federated_forward`` on the
        peer. Returns the peer's result.

        ``scope`` narrows what the peer may do ({"permissions": [...], "tools": [...]})
        and ``ttl`` how long (SMCP delegation chains, spec §6); ``context`` delegates
        further from a context a forwarded request arrived with.

        With an ``inbox`` (see :meth:`federation_inbox`) the request carries a reply ticket
        (spec §9): the peer reports the task as signed results, fetched with
        :meth:`federated_poll_results`. The answer names the ticket under ``reply``; a peer
        that does not implement §9 answers without it. ``reply_until`` is the latest time a
        result is still wanted (default one day, at most 30)."""
        if self._ws is None:
            raise RuntimeError("smcp client not connected")
        from ._federation import forward_request

        me = node_id or self.config.node_id or "wolfgang"
        return await forward_request(self.invoke_tool, me, target_node, task, client_jwt,
                                     hmac_secret=hmac_secret, private_key_pem=private_key_pem,
                                     context=context, scope=scope, ttl=ttl, inbox=inbox,
                                     reply_until=reply_until)

    def federation_inbox(self, *, node_id: str = "", hmac_secret: Any = None,
                         peer_keys: Optional[dict] = None, strict_asymmetric: bool = False) -> Any:
        """The reply tickets this client issued and the results it accepted (spec §9). Result
        signatures are checked like proofs: ``peer_keys`` ({node_id: PEM}) pins a peer to
        PS256, else HS256 with the federation's ``hmac_secret`` (never a session-token key)."""
        from ._federation import ProofValidator, ResultInbox

        me = node_id or self.config.node_id or "wolfgang"
        validator = ProofValidator(me, hmac_secret or "", strict_asymmetric or not hmac_secret)
        for peer, pem in (peer_keys or {}).items():
            validator.register_peer_public_key(peer, pem)
        return ResultInbox(me, validator)

    async def federated_poll_results(self, target_node: str, ticket: str, inbox: Any, *,
                                     node_id: str = "", wait: float = 0.0) -> list:
        """Fetch the results of a task forwarded to ``target_node`` (this connection's peer)
        with a reply ticket, waiting up to ``wait`` seconds (at most 25) for a new one.
        Returns the new, checked results; all of them so far are in
        ``inbox.tickets[ticket]["results"]``, and ``inbox.done(ticket)`` says whether the final
        one arrived."""
        if self._ws is None:
            raise RuntimeError("smcp client not connected")
        from ._federation import poll_results

        me = node_id or self.config.node_id or "wolfgang"
        return await poll_results(self.invoke_tool, me, target_node, ticket, inbox, wait=wait)

    async def disconnect(self) -> None:
        if self._ws is not None:
            try:
                await self._ws.close()
            finally:
                self._ws = None
