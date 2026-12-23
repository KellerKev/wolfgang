"""Optional malgra secure-inference transport for Wolfgang.

malgra (a secure inference proxy) exposes OpenAI /chat/completions over an
RSA->AES-256-GCM encrypted channel + JWT bearer auth. A hosted malgra gateway may
instead authenticate callers with an ordinary API key (`api_key` = bearer) while the
agent's own key signs the per-request `X-Malgra-Attestation`. This module implements
the client side exactly per malgra's docs/CLIENT_INTEGRATION.md (and secure_probe.py):

  handshake (RSA-2048-OAEP wrap of a 32-byte AES key)  ->  per-request
  nonce(12) || AES-256-GCM(body), with responses either `unary` (one blob) or
  `stream` (length-prefixed frames: u32_be(len) || nonce(12) || ciphertext).

Everything is import-guarded and degrades gracefully: a custom model only uses
this when backend == "malgra" and `secure` is set; otherwise the normal
plaintext OpenAI path is used.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import secrets
import struct
import time
from pathlib import Path
from typing import Any, Callable, Iterator, Optional
from urllib.parse import urlsplit

from wolfgang.core import oaa_headers as _hdr
from wolfgang.core.oaa_headers import HeaderConflict  # noqa: F401  (raised from here, caught by callers)

log = logging.getLogger("wolfgang")

# Last `X-Malgra-PII` header seen on a malgra response (e.g. "tokenize; redactions=2; kinds=EMAIL,PHONE"),
# or None when the gate is off / nothing was redacted. Surfaced as a "PII protected" indicator in the TUI.
_LAST_PII: Optional[str] = None
# Last `X-Malgra-Route` header ("local" | "frontier"), or None when local-first routing is off.
_LAST_ROUTE: Optional[str] = None
# Last VERIFIED governance receipt (facts dict) from `X-Malgra-Receipt`, or None.
_LAST_RECEIPT: Optional[dict] = None
# Last `X-Malgra-Sandbox` (verified sandbox posture label, e.g. "dev-tight" | "none"), or None.
_LAST_SANDBOX: Optional[str] = None
# Last `X-Malgra-Profile` (governance profile the request ran under; absent = global), or None.
_LAST_PROFILE: Optional[str] = None
# Last `X-Malgra-Tenant` (tenant id the gateway mapped the caller to), or None.
_LAST_TENANT: Optional[str] = None
# Raw `X-Malgra-Receipt` of the last response (verified or not), or None. Kept so an
# unverifiable receipt is still available for offline verification later.
_LAST_RECEIPT_RAW: Optional[str] = None


def last_pii() -> Optional[str]:
    """The most recent malgra PII-protection status, or None."""
    return _LAST_PII


def last_route() -> Optional[str]:
    """Where the most recent malgra request ran ("local" | "frontier"), or None."""
    return _LAST_ROUTE


def last_receipt() -> Optional[dict]:
    """The most recent VERIFIED governance receipt facts (route/pii/policy/
    config_hash/ledger_seq), or None when absent/unverifiable. Never request content."""
    return _LAST_RECEIPT


def last_sandbox() -> Optional[str]:
    """Verified sandbox posture label the gateway reported for the last request, or None."""
    return _LAST_SANDBOX


def last_profile() -> Optional[str]:
    """Governance profile the last request ran under (None = the gateway's global governance)."""
    return _LAST_PROFILE


def last_tenant() -> Optional[str]:
    """Tenant id the gateway attributed the last request to, or None."""
    return _LAST_TENANT


def last_gateway_info() -> dict:
    """Everything the last gateway response told us, in one dict for the TUI/status views:
    pii, route, sandbox, profile, tenant, receipt (verified facts or None), receipt_raw,
    receipt_verified. Never request content, never PII values."""
    return {
        "pii": _LAST_PII,
        "route": _LAST_ROUTE,
        "sandbox": _LAST_SANDBOX,
        "profile": _LAST_PROFILE,
        "tenant": _LAST_TENANT,
        "receipt": _LAST_RECEIPT,
        "receipt_raw": _LAST_RECEIPT_RAW,
        "receipt_verified": _LAST_RECEIPT is not None,
    }


def last_pii_count() -> int:
    """Redaction count from the most recent malgra response (0 if none)."""
    if not _LAST_PII:
        return 0
    for part in _LAST_PII.split(";"):
        part = part.strip()
        if part.startswith("redactions="):
            try:
                return int(part.split("=", 1)[1])
            except ValueError:
                return 0
    return 0


# Whether the last channel verified the server key against a config-pinned
# fingerprint (cm["malgra_pubkey_sha256"]) — True — vs. trust-on-first-use — False.
_LAST_PINNED: bool = False


def channel_pinned() -> bool:
    """True if the most recent malgra channel verified the server's RSA key
    against a config-pinned SHA-256 fingerprint (vs. trust-on-first-use)."""
    return _LAST_PINNED


_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "::1"}


def _host_of(endpoint: str) -> str:
    """Bare hostname (no scheme/port/path) of a malgra base URL."""
    if not endpoint:
        return ""
    parts = urlsplit(endpoint if "://" in endpoint else f"//{endpoint}")
    host = parts.hostname or parts.path.split("/")[0]
    return (host or "").strip("[]")


def _is_loopback(host: str) -> bool:
    return (host or "").split(":")[0] in _LOOPBACK_HOSTS


def _enforce_https(endpoint: str) -> None:
    """Refuse plaintext http to a non-loopback host (loopback http is allowed)."""
    if not endpoint:
        return
    parts = urlsplit(endpoint if "://" in endpoint else f"//{endpoint}")
    scheme = (parts.scheme or "").lower()
    if scheme == "http" and not _is_loopback(_host_of(endpoint)):
        raise Exception("malgra over plaintext http to a non-local host is refused; use https")


def _norm_fp(fp: str) -> str:
    """Normalize a SHA-256 fingerprint for comparison (lowercase, no colons/spaces)."""
    return "".join((fp or "").lower().split()).replace(":", "")


def _keystore_path() -> Path:
    """Path to the TOFU fingerprint cache (~/.wolfgang/malgra_keys.json)."""
    try:
        from wolfgang import app  # WOLFGANG_HOME respects $WOLFGANG_HOME
        home = Path(app.WOLFGANG_HOME)
    except Exception:
        home = Path(os.environ.get("WOLFGANG_HOME", "~/.wolfgang")).expanduser()
    return home / "malgra_keys.json"


def _load_keystore() -> dict:
    """The pinned keys. No file yet means nothing is pinned. A file that is there but cannot be
    read or is not what this program wrote is an error, not an empty store: treating it as empty
    would pin whatever key answers next, which is exactly what pinning is there to prevent."""
    path = _keystore_path()
    try:
        text = path.read_text()
    except FileNotFoundError:
        return {}
    except OSError as e:
        raise Exception(f"pinned gateway keys cannot be read ({path}: {e}); refusing to pin anew. "
                        "Fix the file's permissions, or remove it to pin every gateway again.") from None
    try:
        store = json.loads(text)
    except ValueError:
        store = None
    if not isinstance(store, dict) or not all(isinstance(v, str) for v in store.values()):
        raise Exception(f"pinned gateway keys are damaged ({path}); refusing to pin anew. "
                        "Remove the file to pin every gateway again.")
    return store


def _save_keystore(store: dict) -> None:
    """Written whole and owner-only from the first byte, then moved into place."""
    path = _keystore_path()
    tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(json.dumps(store, indent=2, sort_keys=True))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except Exception as e:  # pragma: no cover - best-effort persistence
        log.warning("malgra: could not persist key fingerprint: %s", e)
        try:
            os.unlink(tmp)
        except OSError:
            pass


def _verify_pubkey(pub, host: str, pinned_fp: Optional[str]) -> bool:
    """Pin the server's RSA public key. Returns True if verified against a
    config-pinned fingerprint, False if accepted via trust-on-first-use.

    Raises on a fingerprint mismatch (possible MITM) or a changed cached key.
    """
    der = pub.public_bytes(serialization.Encoding.DER,
                           serialization.PublicFormat.SubjectPublicKeyInfo)
    fingerprint = hashlib.sha256(der).hexdigest()

    if pinned_fp:
        if _norm_fp(pinned_fp) != fingerprint:
            raise Exception("malgra server key fingerprint mismatch — possible MITM")
        return True

    # Trust-on-first-use: cache per host; a later mismatch means the key changed.
    store = _load_keystore()
    key = host or "default"
    known = store.get(key)
    if known is None:
        store[key] = fingerprint
        _save_keystore(store)
        log.info("malgra: pinned server key for %s on first use: sha256=%s "
                 "(set malgra_pubkey_sha256 to enforce)", key, fingerprint)
    elif _norm_fp(known) != fingerprint:
        raise Exception("malgra server key fingerprint mismatch — possible MITM")
    return False


def _norm_hex(h: str) -> str:
    return "".join((h or "").lower().split()).replace(":", "")


def _key_document(base: str):
    """The records of the gateway's key document (`GET /v1/instance-keys`, OAA specs/01 §7.1):
    rotations, commitments and the commitment it states for its current key; None when it cannot
    be had."""
    from . import audit
    root = base.rstrip("/")
    if root.endswith("/v1"):
        root = root[:-3]
    r = requests.get(f"{root}/v1/instance-keys", timeout=15)
    if r.status_code != 200:
        return None
    text = getattr(r, "text", None)
    if not isinstance(text, str):
        text = json.dumps(r.json())
    return audit.load_rotations(text)


def pinned_commitment(host: str) -> Optional[tuple]:
    """(key, SHA-256 of the key it is committed to rotate to) pinned for `host`, or None."""
    v = _load_keystore().get(f"commit:{host or 'default'}")
    key, _, nxt = (v or "").partition(":")
    return (key, nxt) if len(key) == 64 and len(nxt) == 64 else None


def _with_pin(host: str, records: list) -> list:
    """The pinned commitment goes first among the records: a key document that states another one
    for that key is then refused (OAA's key_commitments), and a rotation from that key must go
    to the key it names."""
    pin = pinned_commitment(host)
    if not pin:
        return records
    from . import audit
    return [{"action": audit.COMMITMENT_STATED, "pubkey": pin[0], "next_pubkey_sha256": pin[1]}] + records


def _key_walk(base: str, pinned: str) -> tuple:
    """(the keys after `pinned`, oldest first, {key: the hash of its committed successor}) as far as
    the gateway's records prove them, with the commitment pinned for this gateway held against
    them. ([], {}) when the walk does not start from the pinned key, breaks a commitment, or the
    gateway cannot be asked. Never raises."""
    if not base or not pinned or requests is None:
        return [], {}
    try:
        from . import audit
        records = _key_document(base)
        if records is None:
            return [], {}
        keys, _rots, at, commits, _since = audit.key_state(_norm_hex(pinned),
                                                           _with_pin(_host_of(base), records))
        return keys[at + 1:], commits
    except Exception as e:
        log.info("malgra: the gateway's key rotations could not be followed (%s)", e)
        return [], {}


def keys_after(base: str, pinned: str) -> list:
    """The instance keys a gateway moved to after the pinned one, oldest first, as far as its
    rotation records prove it (OAA specs/01 §7). Each record is signed with the key before it, so
    the walk starts at the pinned key and takes nobody's word but its own. A key committed in
    advance to its successor (§7.4: pinned on first use, `pin_commitment`, or stated in the
    records) rotates only to that successor, with the new key's own signature. Empty when the
    gateway serves no rotation that starts from the pinned key, one breaks a commitment, or it
    cannot be asked. Never raises."""
    return _key_walk(base, pinned)[0]


def _remember_commitment(host: str, key: str, commits: dict) -> None:
    """Pin the commitment `commits` names for `key`, the key now pinned for `host`. A key with no
    commitment keeps the earlier pin: it is about an earlier key and still holds."""
    nxt = commits.get(_norm_hex(key))
    if not nxt:
        return
    store = _load_keystore()
    want = f"{_norm_hex(key)}:{nxt}"
    if store.get(f"commit:{host or 'default'}") != want:
        store[f"commit:{host or 'default'}"] = want
        _save_keystore(store)
        log.info("malgra: %s has committed its instance key %s… to its successor; pinned: sha256=%s",
                 host or "gateway", _norm_hex(key)[:12], nxt)


_COMMITMENT_ASKED: set = set()


def pin_commitment(base: str, key: str) -> None:
    """Trust on first use for the key's commitment (OAA specs/01 §7.4): once per run and gateway,
    while no commitment of `key` is pinned, ask the gateway's key document and pin the commitment
    it makes for `key`. A later rotation must then fulfil it, so whoever steals the key cannot
    rotate it to a key of their own. Nothing is pinned while the gateway commits to nothing.
    Never raises."""
    host = _host_of(base)
    key = _norm_hex(key)
    pin = pinned_commitment(host)
    if (pin and pin[0] == key) or (host, key) in _COMMITMENT_ASKED or not base or requests is None:
        return
    _COMMITMENT_ASKED.add((host, key))
    try:
        from . import audit
        records = _key_document(base)
        if records is None:
            return
        _keys, _rots, _at, commits, _since = audit.key_state(key, _with_pin(host, records))
        _remember_commitment(host, key, commits)
    except Exception as e:
        log.warning("malgra: %s: its key document does not agree with the key it signs with or with "
                    "the commitment pinned for it (%s)", host or "gateway", e)


def _verify_server_identity(pem_bytes: bytes, host: str, server_sig_hex: str,
                            server_pubkey_hex: str, pinned_instance: Optional[str],
                            base: str = "") -> tuple[bool, str]:
    """Server-authenticated channel: the malgra *instance* ed25519 identity
    key signs the ephemeral RSA handshake key. Pin the (stable) instance key and
    verify its signature over the RSA PEM — closing the MITM/key-swap gap.

    A gateway that shows another key than the pinned one is an impostor unless its rotation
    records lead from the pinned key to exactly that key (`keys_after`): then it is the same
    gateway after a key rotation.

    Returns (config_pinned, instance_pubkey_hex). Raises on mismatch/bad signature.
    """
    spk = _norm_hex(server_pubkey_hex)
    if pinned_instance:
        if _norm_hex(pinned_instance) != spk:
            later, commits = _key_walk(base, pinned_instance)
            if not later or later[-1] != spk:
                raise Exception("malgra instance pubkey mismatch — possible MITM / key swap")
            log.warning("malgra: %s rotated its instance key (%d rotation(s) verified from the pinned key). "
                        "Set malgra_instance_pubkey to the new key: %s", host, len(later), spk)
            _remember_commitment(host, spk, commits)
        config_pinned = True
    else:
        # Trust-on-first-use on the stable instance key (preferred over the ephemeral RSA key).
        store = _load_keystore()
        key = f"instance:{host or 'default'}"
        known = store.get(key)
        if known is None:
            store[key] = spk
            _save_keystore(store)
            log.info("malgra: pinned instance key for %s on first use: ed25519=%s "
                     "(set malgra_instance_pubkey to enforce)", host, spk)
        elif _norm_hex(known) != spk:
            later, commits = _key_walk(base, known)
            if not later or later[-1] != spk:
                raise Exception("malgra instance pubkey changed — possible MITM / key swap")
            store[key] = spk
            _save_keystore(store)
            _remember_commitment(host, spk, commits)
            log.info("malgra: %s rotated its instance key (%d rotation(s) verified from the pinned key); "
                     "now pinned: %s", host, len(later), spk)
        config_pinned = False
    # The instance key must have signed THIS ephemeral RSA key (raises InvalidSignature on mismatch).
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(spk)).verify(bytes.fromhex(server_sig_hex), pem_bytes)
    if base:
        pin_commitment(base, spk)        # the commitment of the key now in use, on first use
    return config_pinned, spk


def verify_receipt(receipt: str, instance_pubkey_hex: str, request: Optional[dict] = None) -> Optional[dict]:
    """Verify an `X-Malgra-Receipt` (v1.<b64url(canonical_json)>.<hex ed25519 sig>) against
    the pinned instance key. Returns the governance facts (route/pii/policy/...) or None.
    Never contains request content.

    OAA specs/03 §2: the signed bytes must be the canonical form of the body, the body must carry
    `route` and `policy` (a signed value without them is not a receipt), and when the request is
    known, the receipt's `request_sha256` must be that request's."""
    if not receipt or not instance_pubkey_hex or not HAS_CRYPTO:
        return None
    try:
        ver, b64, sig = receipt.split(".")
        if ver != "v1":
            return None
        canon = base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4))
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(_norm_hex(instance_pubkey_hex))) \
            .verify(bytes.fromhex(sig), canon)
        facts = json.loads(canon)
        if not isinstance(facts, dict) or "route" not in facts or "policy" not in facts:
            log.warning("malgra: a signed value without route and policy is not a receipt")
            return None
        if canonical_json(facts).encode("utf-8") != canon:
            log.warning("malgra: receipt body is not in canonical form")
            return None
        if request is not None:
            want = facts.get("request_sha256")
            got = hashlib.sha256(canonical_json(request).encode("utf-8")).hexdigest()
            if not isinstance(want, str) or want.lower() != got:
                log.warning("malgra: receipt is %s", "bound to another request" if want
                            else "not bound to any request (no request_sha256)")
                return None
        # OAA specs/03 §2 steps 6 and 7 (OAA 1.2, 1.4): the caller, policy_hash, detectors and
        # sent_sha256 fields, where present, are checked by OAA's reference verifier; a refusal
        # that names bytes sent to a provider is rejected.
        from . import oaa_verify as _oaa
        try:
            _oaa.check_receipt_12(facts)
        except _oaa.VerifyError as e:
            log.warning("malgra: receipt rejected: %s", e)
            return None
        return facts
    except Exception as e:
        log.warning("malgra: receipt verification failed: %s", e)
        return None


def cached_instance_pubkey(host: str) -> Optional[str]:
    """The ed25519 instance key previously trusted-on-first-use for `host` (learned from a
    secure-channel handshake and cached in the keystore), or None."""
    known = _load_keystore().get(f"instance:{host or 'default'}")
    return _norm_hex(known) if known else None


def pinned_instance_pubkey(host: str) -> Optional[str]:
    """The instance key to check `host`'s evidence with: one pinned in config.toml
    (`malgra_instance_pubkey` on a model of that gateway, as `provider add oaa-gateway` writes
    it), else the key trusted on first use. None when neither is known."""
    try:
        from wolfgang import app
        for cm in app.get_custom_models():
            if (cm.get("malgra_instance_pubkey") and str(cm.get("backend") or "") == "malgra"
                    and _host_of(str(cm.get("endpoint") or "")) == host):
                return _norm_hex(str(cm["malgra_instance_pubkey"]))
    except Exception:
        pass
    return cached_instance_pubkey(host)


_warned_unverified_receipt: set = set()

# Gateways that, in this session, sent a turn Wolfgang had marked private on to a frontier model:
# host -> how it was learnt ("receipt" = the gateway's signed receipt, "header" = unsigned).
_PRIVATE_BREACH: dict = {}


def private_breach(host: str) -> Optional[str]:
    """How it was learnt that this gateway sent a private turn to a frontier model, or None."""
    return _PRIVATE_BREACH.get(host or "gateway")


def reset_private_breach() -> None:
    _PRIVATE_BREACH.clear()


# --- what the gateway says it does with private turns (OAA specs/02 §5) ------------------------

STATEMENT_TTL_SECS = 600
# A statement that could not be fetched or checked is remembered for a shorter while: the gateway
# is not treated as private meanwhile, and asked again soon.
STATEMENT_RETRY_SECS = 60
_STATEMENTS: dict = {}      # (gateway root, sha256 of the credential) -> (fetched at, ttl, statement or None)

# Where a private turn may be answered, by the statement's `kept_on` (and the receipt's `route`).
_OWN_PREMISES = ("local", "guard")       # a model the operator runs as local, or the customer's own


def reset_statements() -> None:
    _STATEMENTS.clear()


def _failed_statement(why: str) -> dict:
    """What `governance_statement` returns for a statement that is there but does not verify. It
    carries nothing the gateway said: an unverified statement could say anything."""
    return {"_verified": False, "_problem": why}


def _statement_key(cm: dict) -> Optional[tuple]:
    """(gateway root, sha256 of the credential): one statement per credential and gateway."""
    root = str(cm.get("endpoint") or "").rstrip("/")
    if root.endswith("/v1"):
        root = root[:-3]
    if not root:
        return None
    return (root, hashlib.sha256(str(cm.get("api_key") or cm.get("jwt_sub") or "").encode()).hexdigest())


def cached_audit_passes(cm: dict) -> Optional[bool]:
    """`audit.passes` of the verified governance statement held for this model's credential, or
    None when none is held (the gateway is not asked here). True means the gateway signed that it
    records every allowed request of this caller, so each receipt must count at least one record
    (OAA specs/14 §1)."""
    key = _statement_key(cm)
    hit = _STATEMENTS.get(key) if key else None
    if not hit or time.time() - hit[0] >= hit[1]:
        return None
    st = hit[2]
    if not isinstance(st, dict) or not st.get("_verified"):
        return None
    passes = (st.get("audit") or {}).get("passes") if isinstance(st.get("audit"), dict) else None
    return passes if isinstance(passes, bool) else None


def audit_passes_for(cm: dict) -> Optional[bool]:
    """`audit.passes` for this gateway model, asking the gateway for its signed governance statement
    when none is held (kept ten minutes), so a receipt counting no record for an allowed request is
    caught whether or not triage is on. None when the gateway gives no verified statement."""
    held = cached_audit_passes(cm)
    if held is not None:
        return held
    try:
        governance_statement(cm)
    except Exception as e:  # pragma: no cover - defensive
        log.info("malgra: governance statement not fetched (%s)", e)
    return cached_audit_passes(cm)


def governance_statement(cm: dict) -> Optional[dict]:
    """The gateway's own statement of the governance that applies to this model's credential:
    `GET /v1/governance`, signed with the instance key (OAA specs/02 §5).

    - None: the gateway offers no statement (it answers the request with an error status, as an
      older gateway does), or there is no endpoint to ask.
    - The statement with `_verified: True`: its kind is `governance`, its `ts` recent, and its
      signature verifies with the instance key that is pinned or was learnt earlier (following key
      rotations).
    - `{"_verified": False, "_problem": ...}`: something answered, and it is not such a statement
      (unsigned, signed with another key, altered, old, malformed), or the gateway could not be
      asked. A statement that fails verification is never read as saying nothing: it makes no
      gateway private.

    Kept for ten minutes (a failure for one)."""
    if requests is None:
        return None
    key = _statement_key(cm)
    if key is None:
        return None
    root = key[0]
    try:
        bearer = resolve_bearer(cm)
    except Exception:
        bearer = ""
    now = time.time()
    hit = _STATEMENTS.get(key)
    if hit and now - hit[0] < hit[1]:
        return hit[2]
    host = _host_of(root)
    try:
        r = requests.get(f"{root}/v1/governance", headers={"Authorization": f"Bearer {bearer}"} if bearer else {},
                         timeout=10)
    except Exception as e:
        log.info("malgra: %s could not be asked for its governance statement (%s)", host or "gateway", e)
        statement = _failed_statement("the gateway could not be asked")
    else:
        statement = None if r.status_code != 200 else _check_statement(r, root, host, cm, now)
    if statement is not None and not statement.get("_verified"):
        log.warning("malgra: %s: governance statement not verified (%s); the gateway is not treated "
                    "as keeping private turns", host or "gateway", statement.get("_problem"))
    _STATEMENTS[key] = (now, STATEMENT_TTL_SECS if statement is None or statement.get("_verified")
                        else STATEMENT_RETRY_SECS, statement)
    return statement


def _check_statement(r, root: str, host: str, cm: dict, now: float) -> dict:
    try:
        doc = r.json()
    except Exception:
        return _failed_statement("the answer is not JSON")
    body = doc.get("statement") if isinstance(doc, dict) else None
    if not isinstance(body, dict) or body.get("kind") != "governance":
        return _failed_statement("the answer is not a governance statement")
    try:
        ts = int(body.get("ts"))
    except (TypeError, ValueError):
        return _failed_statement("the statement carries no time")
    if abs(now - ts) > STATEMENT_TTL_SECS:
        return _failed_statement("the statement is not recent")
    pinned = cm.get("malgra_instance_pubkey") or cached_instance_pubkey(host)
    if not pinned:
        return _failed_statement("no instance key of this gateway is pinned or known to check it with")
    sig = doc.get("sig")
    if not isinstance(sig, str) or not sig:
        return _failed_statement("the statement is not signed")
    try:
        signed = canonical_json(body).encode("utf-8")
    except Exception:
        return _failed_statement("the statement has no canonical form")
    for k in [_norm_hex(pinned)] + keys_after(root, pinned):
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(k)).verify(bytes.fromhex(sig), signed)
        except Exception:
            continue
        problem = _statement_policy_problem(body)
        return _failed_statement(problem) if problem else dict(body, _verified=True)
    return _failed_statement("the statement is not signed with the gateway's instance key")


def _is_hash(v) -> bool:
    return isinstance(v, str) and len(v) == 64 and all(c in "0123456789abcdef" for c in v)


def _statement_policy_problem(body: dict) -> Optional[str]:
    """The policy a statement names for its caller (`policy.hash`, and `policy.document`, the policy
    object itself): the hash is 64 lowercase hex characters and is the document's canonical_sha256
    (OAA specs/03 §1 policy_hash). A statement that names neither is fine: it says nothing of it."""
    pol = body.get("policy")
    if not isinstance(pol, dict) or ("hash" not in pol and "document" not in pol):
        return None
    h, doc = pol.get("hash"), pol.get("document")
    if not _is_hash(h):
        return "the statement's policy hash is missing or not 64 lowercase hex characters"
    if "document" in pol:
        from . import oaa_verify as _oaa
        if not isinstance(doc, dict):
            return "the statement's policy document is not an object"
        if _oaa.canonical_sha256(doc) != h:
            return "the statement's policy document does not hash to the policy hash it states"
    return None


POLICY_REFRESH_SECS = 30


def statement_policy(cm: dict, refresh: bool = False) -> Optional[dict]:
    """The policy the gateway's verified statement says governs this model's credential:
    {"hash": ..., "document": ... (when it gives one), "config_hash", "ts" and "ver": the statement's}, or None
    (no verified statement, or one that names no policy). With `refresh`, a statement held for longer than POLICY_REFRESH_SECS is asked
    for again: the configuration may have changed since it was signed."""
    key = _statement_key(cm)
    if key is None:
        return None
    hit = _STATEMENTS.get(key)
    if refresh and hit and time.time() - hit[0] > POLICY_REFRESH_SECS:
        _STATEMENTS.pop(key, None)
    try:
        st = governance_statement(cm)
    except Exception as e:  # pragma: no cover - defensive
        log.info("malgra: governance statement not fetched (%s)", e)
        return None
    pol = (st or {}).get("policy") if (st or {}).get("_verified") else None
    if not isinstance(pol, dict) or not _is_hash(pol.get("hash")):
        return None
    out = {k: pol[k] for k in ("hash", "document") if k in pol}
    if isinstance(st.get("config_hash"), str):
        out["config_hash"] = st["config_hash"]
    if isinstance(st.get("ts"), int) and not isinstance(st.get("ts"), bool):
        out["ts"] = st["ts"]
    if isinstance(st.get("ver"), str):
        out["ver"] = st["ver"]
    return out


def policy_of(cm: dict) -> Callable:
    """`policy_of(refresh) -> statement_policy(...)` for this model, for the receipt checks."""
    return lambda refresh=False: statement_policy(cm, refresh)


def _policy_problem(facts: dict, policy_of: Optional[Callable]) -> Optional[str]:
    """A receipt's `policy_hash` against the policy the gateway's signed statement names for this
    caller (OAA 1.5 draft, specs/02 §5). A statement signed before the receipt may predate a change
    of the configuration or of the gateway itself, so a fresh one is asked for first. Against a
    statement signed at or after the receipt, another policy under the same `config_hash` and the
    same gateway version (`ver`) is the finding; under another `config_hash` or `ver` the two cannot
    be compared (a gateway release may change how the hash is computed). Nothing is checked without
    a statement that names a policy."""
    ph = facts.get("policy_hash")
    if policy_of is None or not isinstance(ph, str):
        return None

    def older(st: dict) -> bool:
        try:
            return int(st.get("ts")) < int(facts.get("ts"))
        except (TypeError, ValueError):
            return True

    try:
        st = policy_of(False)
        if st and st.get("hash") != ph and older(st):
            st = policy_of(True)
    except Exception as e:  # pragma: no cover - defensive
        log.info("malgra: the statement's policy could not be compared (%s)", e)
        return None
    want = (st or {}).get("hash")
    if not want or want == ph:
        return None
    if older(st):
        log.info("malgra: a receipt names policy %s…, the statement held (signed before it) %s…; "
                 "not compared", ph[:12], want[:12])
        return None
    if st.get("config_hash") != facts.get("config_hash"):
        log.info("malgra: a receipt names policy %s… under another configuration than the statement; "
                 "not compared", ph[:12])
        return None
    if st.get("ver") != facts.get("ver"):
        log.info("malgra: a receipt names policy %s… from gateway %s, the statement is of %s; "
                 "not compared", ph[:12], facts.get("ver"), st.get("ver"))
        return None
    return (f"its receipt names policy {ph[:12]}…, but the gateway's signed statement says policy "
            f"{want[:12]}… governs this caller under the same configuration and gateway version")


def _accepts_hosted(cm: dict) -> bool:
    """The person chose a guard the operator runs for them (`accept_guard_hosted = true` on the
    model): its model then counts as a place a private turn may be answered. By default it does
    not: it reads turns unmasked and is not the customer's own model (OAA specs/02 §5, 11)."""
    return cm.get("accept_guard_hosted") is True


def _rule_of(st: Optional[dict]) -> Optional[dict]:
    rule = (st or {}).get("private_turns")
    return rule if isinstance(rule, dict) else None


def keeps_private_turns(cm: dict) -> Optional[bool]:
    """Does this gateway keep a turn marked private off frontier models, by its own verified
    statement (OAA specs/02 §5)? Exactly when `honoured` is true, `kept_on` does not name
    `guard_hosted`, and either `otherwise` is `refuse` or `kept_on` names `guard`.

    None: the gateway offers no statement (an older gateway); then only its receipts tell, after
    the fact (`_check_private_route`). False: it says it may forward them, or its statement does not
    verify. With `accept_guard_hosted`, the person's own choice, `guard_hosted` counts as `guard`.
    A gateway in warn mode needs no exception here: it still honours a privacy label it can decode
    from a failed attestation (specs/04 §4), and it does not sign `otherwise: refuse`."""
    st = governance_statement(cm)
    if st is None:
        return None
    if not st.get("_verified"):
        return False
    rule = _rule_of(st)
    if rule is None or rule.get("honoured") is not True:
        return False
    kept_on = rule.get("kept_on") if isinstance(rule.get("kept_on"), list) else []
    if "floor" in rule and rule.get("otherwise") != "refuse":
        return False                    # a floor means refuse (specs/02 §5); a statement that disagrees
    guard = "guard" in kept_on
    if "guard_hosted" in kept_on:
        if not _accepts_hosted(cm):
            return False
        guard = True
    return rule.get("otherwise") == "refuse" or guard


def private_turns_here(cm: dict) -> tuple:
    """(may a private turn be sent to this gateway, why not). True: the gateway keeps it off frontier
    models and can answer it somewhere (`kept_on` names a place). False: it may forward it, its
    statement does not verify, or it would only refuse it: when `kept_on` is empty and `otherwise`
    is `refuse`, the turn is better not sent at all, so it never leaves this machine (specs/02 §5).
    None: no statement; the receipts decide afterwards."""
    keeps = keeps_private_turns(cm)
    if keeps is None:
        return None, ""
    if keeps is False:
        st = governance_statement(cm) or {}
        if not st.get("_verified"):
            return False, f"its governance statement does not verify ({st.get('_problem')})"
        return False, "it states that it may forward private turns to a frontier model"
    rule = _rule_of(governance_statement(cm)) or {}
    kept_on = rule.get("kept_on") if isinstance(rule.get("kept_on"), list) else []
    places = set(_OWN_PREMISES) | ({"guard_hosted"} if _accepts_hosted(cm) else set())
    if not places.intersection(kept_on):
        return False, "it can only refuse private turns (it keeps them nowhere)"
    return True, ""


_PRIVACY_LEVELS = ("public", "internal", "confidential", "restricted")


def statement_floor(cm: dict) -> Optional[str]:
    """The control plane's minimum privacy for this caller, from the gateway's verified statement
    (`private_turns.floor`, OAA specs/02 §5): `private`, or a level. Every turn to this gateway
    counts as at least that private, and the agent applies it to its own decision as well."""
    st = governance_statement(cm)
    if not st or not st.get("_verified"):
        return None
    floor = (_rule_of(st) or {}).get("floor")
    if floor == "private" or floor in _PRIVACY_LEVELS:
        return floor
    return None


def _route_left_premises(route: Optional[str], accept_hosted: bool) -> bool:
    """Did an answer with this `route` (OAA specs/03 §1) take the turn off the premises a private turn
    must stay on? `local` and `guard` did not, `none` is a refusal. `guard_hosted` did, unless the
    person chose a hosted guard. `frontier`, and any route this agent does not know, did."""
    if route in (None, "none") or route in _OWN_PREMISES:
        return False
    if route == "guard_hosted":
        return not accept_hosted
    return True


def _check_private_route(host: str, signed_route: Optional[str], header_route: Optional[str],
                         accept_hosted: bool = False) -> None:
    """A gateway counts as private because it keeps private turns on a model its operator or the
    customer controls, or refuses them. That is the gateway's setting, so it is checked: every
    answer says where the request went. When a turn that was marked private left those premises,
    the gateway is not treated as private for the rest of the session and the person is told.

    Only the signed receipt decides where the turn went: with a verified receipt the unsigned
    headers (`X-Malgra-Route`, `X-Malgra-Guard`) are not read at all. Without one, the plain route
    header can only count against the gateway (it admits a frontier answer), never excuse it."""
    if signed_route is not None:
        left, how = _route_left_premises(signed_route, accept_hosted), "receipt"
    else:
        left, how = header_route is not None and _route_left_premises(header_route, accept_hosted), "header"
    if not left:
        return
    try:
        from wolfgang.plugins.guardian import triage
        if not triage.active_private():
            return
    except Exception:
        return
    key = host or "gateway"
    if key in _PRIVATE_BREACH:
        return
    _PRIVATE_BREACH[key] = how
    route = signed_route if signed_route is not None else header_route
    log.warning("guardian: %s sent a private turn to %s (%s). It is no longer treated as private in "
                "this session. A gateway keeps private turns local only with attestation_triage = true "
                "and attestation_private_fallback = \"block\".", key,
                "a guard its operator runs" if route == "guard_hosted" else "a frontier model",
                "its signed receipt says so" if how == "receipt" else "its response header says so")


class ReceiptRefused(Exception):
    """A governed answer refused because it came without a verified receipt bound to the request,
    or with one whose record count shows the request was not recorded (`malgra_require_receipt`).
    The answer is not used. Not a transient error: the request is not sent again."""

    transient = False

    def __init__(self, problem: str) -> None:
        self.problem = problem
        super().__init__(f"the gateway's answer was not used: {problem}. This model requires a "
                         f"verified receipt for every answer (malgra_require_receipt = true)")


class GatewayRefused(Exception):
    """The gateway refused the request and said so in an answer (OAA specs/10 §7): HTTP 200 with
    `OAA-Blocked: <rule>` (or `X-Malgra-Blocked`) and a receipt that says `policy: block`. Its text
    is the gateway's, not the model's, so it ends the turn as a refusal, exactly like an HTTP 403,
    and is not added to the conversation. The receipt was verified and kept before this is raised.
    `rule` is the one the verified receipt names, else the header's. Not a transient error."""

    transient = False

    def __init__(self, rule: Optional[str], problem: Optional[str] = None, detail: str = "") -> None:
        self.rule, self.problem, self.detail = rule, problem, detail
        super().__init__(rule)

    def __str__(self) -> str:
        msg = f"the gateway refused the request (rule: {self.rule or 'not named'})"
        if self.detail:
            msg += f": {self.detail}"
        return refusal_message(msg, self.problem, True)


def refusal_text(body) -> str:
    """The gateway's own words in a refusal's body (an OpenAI answer, whole or streamed, or an
    error object), on one line and at most 300 characters; "" when there are none."""
    if isinstance(body, bytes):
        body = body.decode("utf-8", "replace")
    body = (body or "").strip()
    text = ""
    try:
        doc = json.loads(body)
        if isinstance(doc, dict):
            ch = (doc.get("choices") or [{}])[0] or {}
            text = ((ch.get("message") or {}).get("content") or
                    ((doc.get("error") or {}).get("message") if isinstance(doc.get("error"), dict) else "") or "")
    except (ValueError, TypeError, AttributeError, IndexError):
        parts = []
        for line in body.splitlines():
            line = line.strip()
            if not line.startswith("data:") or line[5:].strip() == "[DONE]":
                continue
            try:
                ch = (json.loads(line[5:]).get("choices") or [{}])[0] or {}
                parts.append(str((ch.get("delta") or {}).get("content") or ""))
            except (ValueError, TypeError, AttributeError, IndexError):
                continue
        text = "".join(parts)
    return " ".join(str(text).split())[:300]


def _check_receipt(raw: Optional[str], *, instance_pubkey: Optional[str] = None,
                   pinned_instance: Optional[str] = None, host: str = "", base: str = "",
                   request: Optional[dict] = None, audit_passes: Optional[bool] = None,
                   what: str = "response", policy_of: Optional[Callable] = None) -> tuple:
    """Verify one response's receipt and keep it: -> (facts | None, problem | None).

    The key, in order: `instance_pubkey` (the key the secure handshake just verified) >
    `pinned_instance` (config `malgra_instance_pubkey`) > the key cached on first use for `host`,
    and the gateway's recorded key rotations from it. A verified receipt bound to `request` is kept
    (audit.py) and its `records` count checked (OAA specs/14 §1). Answers and refusals alike."""
    if not raw:
        return None, "the gateway sent no receipt"
    key = instance_pubkey or pinned_instance or cached_instance_pubkey(host)
    if not key:
        if host not in _warned_unverified_receipt:
            _warned_unverified_receipt.add(host)
            log.info("malgra: %s sent a governance receipt but no instance key is known — set "
                     "malgra_instance_pubkey to verify receipts on the plaintext path", host or "gateway")
        return None, "no instance key of the gateway is pinned or known to verify its receipt with"
    facts = verify_receipt(raw, key, request)
    if facts is None and base and not instance_pubkey:
        # Not signed with the key we know: the same gateway after a key rotation, if its
        # rotation records lead from our key to the one that signed this receipt.
        later_keys, commits = _key_walk(base, key)
        for later in reversed(later_keys):
            facts = verify_receipt(raw, later, request)
            if facts is not None:
                if pinned_instance:
                    log.warning("malgra: %s rotated its instance key; set malgra_instance_pubkey "
                                "to the new key: %s", host or "gateway", later)
                else:
                    store = _load_keystore()
                    store[f"instance:{host or 'default'}"] = later
                    _save_keystore(store)
                    _remember_commitment(host, later, commits)
                    log.info("malgra: %s rotated its instance key; now pinned: %s", host or "gateway", later)
                break
    if facts is None:
        log.warning("malgra: %s: %s carried an UNVERIFIABLE receipt — treat governance claims "
                    "with caution", host or "gateway", what)
        return None, ("its receipt does not verify with the gateway's instance key, or is not "
                      "bound to the request sent")
    from . import audit as _audit
    try:   # keep it: a ledger shown later must agree with every receipt (audit.py)
        _audit.record_receipt(raw, host)
    except Exception as e:
        log.warning("malgra: receipt not kept (%s)", e)
    log.info("malgra receipt verified: route=%s pii=%s policy=%s ledger_seq=%s records=%s",
             facts.get("route"), facts.get("pii"), facts.get("policy"),
             facts.get("ledger_seq"), facts.get("records"))
    problem = None
    # OAA specs/14 §1: the receipt counts the records of this request the ledger holds
    for p in _audit.receipt_records_problems(facts, audit_passes):
        log.warning("malgra: %s: the receipt of request %s: %s", host or "gateway",
                    facts.get("req") or "(no req)", p)
        problem = problem or f"its receipt says the request was not recorded ({p})"
    # OAA specs/03 §2 step 6: the policy the receipt names is the one the signed statement names
    p = _policy_problem(facts, policy_of)
    if p:
        log.warning("malgra: %s: the receipt of request %s: %s", host or "gateway",
                    facts.get("req") or "(no req)", p)
        problem = problem or p
    return facts, problem


def check_refusal(headers, status: int, *, instance_pubkey: Optional[str] = None,
                  pinned_instance: Optional[str] = None, host: str = "", base: str = "",
                  request: Optional[dict] = None, audit_passes: Optional[bool] = None,
                  policy_of: Optional[Callable] = None) -> Optional[str]:
    """The receipt of a refusal (an HTTP error from the gateway), checked like an answer's.

    The gateway signs a receipt for every request it refuses (`policy: block`, the rule, and since
    OAA 1.1 `records` >= 1: specs/14 §1). It is verified with the instance key and against the
    request sent, kept for `/receipts audit`, and its count checked: a refusal the gateway did not
    record is the case the count exists to expose. A 403 without a receipt, or with one that does
    not verify, is logged too. Returns the problem, if any; the caller raises the refusal either way
    and adds the problem to it with `malgra_require_receipt`. Never raises."""
    try:
        try:
            raw = _hdr.get(headers, "Receipt")
        except HeaderConflict as e:
            log.warning("malgra: %s: refusal (HTTP %s): %s", host or "gateway", status, e)
            return str(e)
        if raw is None and status != 403:
            return None   # an error before governance (auth, upstream): no receipt is owed
        _facts, problem = _check_receipt(raw, instance_pubkey=instance_pubkey,
                                         pinned_instance=pinned_instance, host=host, base=base,
                                         request=request, audit_passes=audit_passes, what="refusal",
                                         policy_of=policy_of)
        if problem:
            log.warning("malgra: %s: refusal (HTTP %s): %s", host or "gateway", status, problem)
        return problem
    except Exception as e:  # pragma: no cover - defensive: a refusal stays a refusal
        log.warning("malgra: could not check the refusal's receipt: %s", e)
        return None


def refusal_message(message: str, problem: Optional[str], required: bool) -> str:
    """A refusal's error text: with `malgra_require_receipt`, a receipt problem is reported in
    addition to the refusal, never instead of it."""
    if problem and required:
        return f"{message} [receipt problem: {problem}; malgra_require_receipt = true]"
    return message


def record_response_headers(headers, *, instance_pubkey: Optional[str] = None,
                            pinned_instance: Optional[str] = None, host: str = "", base: str = "",
                            request: Optional[dict] = None, accept_hosted: bool = False,
                            require_receipt: bool = False, audit_passes: Optional[bool] = None,
                            policy_of: Optional[Callable] = None) -> dict:
    """Capture the gateway's governance headers from ONE response into the module-level
    "last gateway info" (PII/route/sandbox/profile/tenant + a verified receipt).

    Shared by the encrypted channel and the plaintext (HTTPS-through-a-reverse-proxy)
    path, so both feed the same TUI indicators. Streaming responses call this as soon as
    the response starts (headers are complete before the body).

    Receipt verification key, in order: `instance_pubkey` (the key the secure handshake
    just verified) > `pinned_instance` (config `malgra_instance_pubkey`) > the key cached
    on first use for `host`. Without any, the receipt is kept raw but NOT verified —
    same trust semantics as the channel: pin to enforce, TOFU otherwise.

    `request` is the body that was sent, on both paths: a receipt verifies only when its
    `request_sha256` is that body's (OAA specs/03 §2 step 4), so a receipt for another request is
    not taken for this one's.

    A verified receipt's `records` count (OAA specs/14 §1) is checked: a refusal counted with no
    record, or, with `audit_passes` (the caller's verified statement says every allowed request is
    recorded), an allowed request counted with none, is logged as a warning. A receipt without
    `records` (an OAA 1.0 gateway) is accepted as before.

    `require_receipt` (`malgra_require_receipt`): an answer without a verified receipt bound to
    `request`, or with such a count problem, raises ReceiptRefused once the headers are recorded,
    before any of the body is read.

    Headers are read under their `OAA-` names or their earlier `X-Malgra-` names (OAA specs/00
    §2.1); a header present under both with different values raises HeaderConflict and the
    response is not used. A refusal answered as an answer (`OAA-Blocked`, or a verified receipt
    that says `policy: block`; specs/10 §7) raises GatewayRefused once its receipt is checked and
    kept, so the gateway's text is never taken for the model's.
    """
    global _LAST_PII, _LAST_ROUTE, _LAST_RECEIPT, _LAST_RECEIPT_RAW
    global _LAST_SANDBOX, _LAST_PROFILE, _LAST_TENANT

    # Every header first, so a conflict refuses the response before anything of it is kept.
    names = ("PII", "Route", "Sandbox", "Profile", "Tenant", "Receipt", "Blocked")
    try:
        got = {n: _hdr.get(headers, n) for n in names}
    except HeaderConflict as e:
        _LAST_PII = _LAST_ROUTE = _LAST_SANDBOX = _LAST_PROFILE = _LAST_TENANT = None
        _LAST_RECEIPT = _LAST_RECEIPT_RAW = None
        log.warning("malgra: %s: %s", host or "gateway", e)
        raise
    # Count + kinds only — never PII values (malgra never sends them).
    _LAST_PII, _LAST_ROUTE = got["PII"], got["Route"]
    _LAST_SANDBOX, _LAST_PROFILE, _LAST_TENANT = got["Sandbox"], got["Profile"], got["Tenant"]

    # Capture + verify the per-request governance receipt (signed by the instance key)
    # as portable, offline-verifiable proof of how the request was governed.
    _LAST_RECEIPT = None
    _LAST_RECEIPT_RAW = got["Receipt"]
    _LAST_RECEIPT, problem = _check_receipt(_LAST_RECEIPT_RAW, instance_pubkey=instance_pubkey,
                                            pinned_instance=pinned_instance, host=host, base=base,
                                            request=request, audit_passes=audit_passes,
                                            policy_of=policy_of)
    # Where did a private turn go? Only the signed receipt decides; the plain header can only
    # count against the gateway.
    signed_route = (_LAST_RECEIPT or {}).get("route") if _LAST_RECEIPT is not None else None
    if _LAST_RECEIPT is not None and not isinstance(signed_route, str):
        signed_route = "unknown"
    _check_private_route(host, signed_route, _LAST_ROUTE, accept_hosted)
    signed_block = _LAST_RECEIPT is not None and _LAST_RECEIPT.get("policy") == "block"
    if got["Blocked"] or signed_block:
        signed_rule = _LAST_RECEIPT.get("rule") if signed_block else None
        signed_rule = signed_rule if isinstance(signed_rule, str) and signed_rule else None
        if signed_rule and got["Blocked"] and signed_rule != got["Blocked"]:
            log.warning("malgra: %s: the refusal's Blocked header names rule %r, its receipt %r",
                        host or "gateway", got["Blocked"], signed_rule)
        rule = signed_rule or got["Blocked"]
        log.info("malgra: %s refused the request (rule %s)", host or "gateway", rule)
        raise GatewayRefused(rule, problem if require_receipt else None)
    if require_receipt and problem:
        log.warning("malgra: %s: answer refused: %s", host or "gateway", problem)
        raise ReceiptRefused(problem)
    return last_gateway_info()


def requires_receipt(cm: dict) -> bool:
    """`malgra_require_receipt = true` on the model: an answer is used only with a verified receipt
    bound to the request sent (OAA specs/14 §6)."""
    return cm.get("malgra_require_receipt") is True


def _close(response) -> None:
    try:
        response.close()
    except Exception:
        pass


def response_recorder(cm: dict, request: Optional[dict] = None) -> Callable:
    """An `on_response(response)` hook for the plaintext streaming path of a malgra custom
    model: records the gateway headers of each response (verifying the receipt against the
    config-pinned `malgra_instance_pubkey`, else the key cached on first use, and against
    `request`, the body that was sent).

    It raises only ReceiptRefused (with `malgra_require_receipt` an answer without a verified
    receipt is not used), GatewayRefused (the gateway refused the request in an answer) and
    HeaderConflict (a header under both names with different values), deliberately: the hook runs
    before any of the body is read. Every other recording failure is logged and swallowed, so it
    cannot break the inference stream."""
    host = _host_of(cm.get("endpoint") or "")
    pinned = cm.get("malgra_instance_pubkey")
    required = requires_receipt(cm)

    def _hook(response) -> None:
        try:
            record_response_headers(getattr(response, "headers", {}) or {},
                                    pinned_instance=pinned, host=host,
                                    base=str(cm.get("endpoint") or "").rstrip("/"),
                                    request=request, accept_hosted=_accepts_hosted(cm),
                                    require_receipt=required, audit_passes=audit_passes_for(cm),
                                    policy_of=policy_of(cm))
        except GatewayRefused as e:
            try:                                     # the gateway's own words, for the error line
                e.detail = refusal_text(response.text)
            except Exception:
                pass
            _close(response)
            raise
        except (ReceiptRefused, HeaderConflict):
            _close(response)
            raise
        except Exception as e:  # pragma: no cover - defensive
            log.warning("malgra: could not record gateway headers: %s", e)

    def _refusal(response) -> Optional[str]:
        """For an error response: its receipt checked (check_refusal); -> the text to add to the
        refusal with `malgra_require_receipt`, else None. Never raises."""
        problem = check_refusal(getattr(response, "headers", {}) or {},
                                getattr(response, "status_code", 0) or 0, pinned_instance=pinned,
                                host=host, base=str(cm.get("endpoint") or "").rstrip("/"),
                                request=request, audit_passes=audit_passes_for(cm),
                                policy_of=policy_of(cm))
        return problem if (problem and required) else None

    _hook.refusal = _refusal
    return _hook


try:
    import requests
except Exception:  # pragma: no cover
    requests = None

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives import hashes, serialization
    HAS_CRYPTO = True
except Exception:  # pragma: no cover
    HAS_CRYPTO = False

try:
    import jwt
    HAS_JWT = True
except Exception:  # pragma: no cover
    HAS_JWT = False


# --- JWT bearer (HS256 shared secret, or RS256 private key) ------------------

def mint_jwt(cm: dict) -> str:
    """Return a bearer for a malgra custom model, or "" if none configured.

    Precedence: XAA (an IdP-issued, user-scoped access token) > static HS256/RS256 self-signed JWT."""
    xaa_cfg = cm.get("xaa")
    if xaa_cfg:
        try:
            from wolfgang.plugins import xaa as _xaa
            cfg = dict(xaa_cfg)
            cfg.setdefault("resource_token_url", f"{(cm.get('endpoint') or '').rstrip('/')}/oauth/token")
            return _xaa.get_access_token(cfg)
        except Exception as e:
            log.warning("malgra XAA token failed: %s", e)
            return ""
    if not HAS_JWT:
        return ""
    sub = cm.get("jwt_sub") or cm.get("agent_id") or "wolfgang"
    now = int(time.time())
    payload = {
        "sub": sub,
        "iat": now,
        "exp": now + 120,
        "jti": secrets.token_hex(16),
        "aud": _host_of(cm.get("endpoint") or ""),
    }
    alg = (cm.get("jwt_alg") or "").upper()
    try:
        if cm.get("jwt_secret"):
            tok = jwt.encode(payload, cm["jwt_secret"], algorithm=alg or "HS256")
        elif cm.get("jwt_key_file"):
            key = Path(cm["jwt_key_file"]).expanduser().read_bytes()
            tok = jwt.encode(payload, key, algorithm=alg or "RS256")
        else:
            return ""
        return tok.decode() if isinstance(tok, bytes) else tok
    except Exception as e:
        log.warning("malgra JWT mint failed: %s", e)
        return ""


def uses_api_key(cm: dict) -> bool:
    """True when this malgra model authenticates with a plain API key (hosted gateway).

    A hosted gateway typically fronts many callers and authenticates each with an ordinary
    API key (`api_key`, resolvable via `${secret:NAME}`), while still verifying the agent's
    own signed `X-Malgra-Attestation`. The key material (`jwt_secret` / `jwt_key_file`) then
    signs attestations only and never becomes the bearer."""
    return bool(cm.get("api_key"))


def resolve_bearer(cm: dict) -> str:
    """The `Authorization: Bearer` value for a malgra custom model, or "" when none.

    Precedence: `api_key` (hosted gateway: the caller's key) > `mint_jwt` (XAA access token,
    else an HS256/RS256 self-signed identity JWT). With an api_key the JWT key material is
    used solely to sign `X-Malgra-Attestation`."""
    if uses_api_key(cm):
        return str(cm["api_key"])
    return mint_jwt(cm)


# --- per-request attestation (X-Malgra-Attestation) --------------------------

def canonical_json(obj) -> str:
    """Canonical JSON for attestation hashing: RFC 8785 (OAA specs/00 §3). Locked across
    implementations by tests/data/attestation-vector.json, a copy of the OAA vector."""
    from wolfgang.core.jcs import canonical
    return canonical(obj)


def prompt_sha256(payload) -> str:
    """Hex SHA-256 of the canonical request body — the attestation's binding hash."""
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


_warned_unsigned: set = set()


def _warn_unsigned(cm: dict, why: str) -> None:
    """One warning per endpoint per session when a malgra request goes out with
    NO attestation header — silent unsigned transmission looks identical to a
    working attested setup, so make the misconfiguration visible locally."""
    key = str(cm.get("endpoint") or cm.get("name") or "?")
    if key in _warned_unsigned:
        return
    _warned_unsigned.add(key)
    log.warning("malgra request to %s carries NO attestation (%s) — enforcement is "
                "entirely server-side; configure jwt_secret or jwt_key_file to sign", key, why)


ATTESTATION_TYP = "oaa-att+jwt"


def sign_attestation(cm: dict, payload: dict, *, checks=None, spans=None, mcp=None,
                     sandbox=None) -> str:
    """Sign a per-request attestation JWT over `payload` with this agent's key (OAA specs/04).

    Shares mint_jwt's key resolution (jwt_secret -> HS256, jwt_key_file -> RS256). Returns ""
    when signing is unavailable (no key material / no pyjwt): the request then carries no
    attestation header and malgra's `require_attestation` policy decides its fate. Claims bind
    this exact payload (prompt_sha256 over canonical JSON), are single-use (jti), short-lived,
    and carry the client guard verdicts (`checks`) + provenance `spans` later phases fill in.

    `sandbox` (the dict from harness_sandbox_evidence()["sandbox"], including the launcher
    voucher forwarded verbatim) lands in the reserved `env` claim; malgra's [policy.sandbox]
    verifies the voucher signature server-side. No sandbox -> the historical `env: {}`.
    When this process holds a sandbox key (OAA specs/05 §3), `env.sandbox.proof` is the proof
    for exactly this attestation: its jti, its prompt_sha256 and its mcp claim.
    """
    if not HAS_JWT:
        _warn_unsigned(cm, "pyjwt not installed")
        return ""
    sub = cm.get("jwt_sub") or cm.get("agent_id") or "wolfgang"
    now = int(time.time())
    claims = {
        "sub": sub,
        "iat": now,
        "exp": now + 120,
        "jti": secrets.token_hex(16),
        "aud": _host_of(cm.get("endpoint") or ""),
        "prompt_sha256": prompt_sha256(payload),
        "spans": spans or [],
        "checks": checks if checks is not None else [
            {"name": "content-guard", "version": "none-0", "verdict": "allow", "score": 0.0}
        ],
        "mcp": mcp or [],
        "env": {"sandbox": sandbox} if sandbox else {},
    }
    if sandbox:
        try:
            from wolfgang.core import sandbox_status
            proof = sandbox_status.sandbox_proof(claims["jti"], claims["prompt_sha256"], claims["mcp"])
        except Exception as e:
            log.warning("sandbox proof failed: %s", e)
            proof = None
        if proof:
            claims["env"] = {"sandbox": {**sandbox, "proof": proof}}
    alg = (cm.get("jwt_alg") or "").upper()
    # Typed (OAA specs/04 §1): the same key also signs the agent's bearer token, and a gateway
    # must be able to tell the two apart, so an attestation seen in transit is no identity.
    typ = {"typ": ATTESTATION_TYP}
    try:
        if cm.get("jwt_secret"):
            tok = jwt.encode(claims, cm["jwt_secret"], algorithm=alg or "HS256", headers=typ)
        elif cm.get("jwt_key_file"):
            key = Path(cm["jwt_key_file"]).expanduser().read_bytes()
            tok = jwt.encode(claims, key, algorithm=alg or "RS256", headers=typ)
        else:
            _warn_unsigned(cm, "no jwt_secret / jwt_key_file configured")
            return ""
        return tok.decode() if isinstance(tok, bytes) else tok
    except Exception as e:
        log.warning("malgra attestation sign failed: %s", e)
        return ""


# --- encrypted channel -------------------------------------------------------

CHANNEL_V2 = "oaa-channel-2"
CHANNEL_V3 = "oaa-channel-3"
# Request headers that travel inside the sealed body in version 3.
SEALED_HEADERS = ("Authorization", "OAA-Attestation", "X-Malgra-Attestation", "OAA-Route", "X-Malgra-Route",
                  "x-api-key")


def channel_v2_proof(secret: str, client_nonce: str, ts: int, label: str = CHANNEL_V2) -> str:
    """The pre-shared secret, proven for one handshake (OAA specs/06 §5.1); version 3 uses its label."""
    import hmac as _hmac
    return _hmac.new(secret.encode(), f"{label} handshake\n{client_nonce}\n{ts}".encode(),
                     hashlib.sha256).hexdigest()


def channel_transcript(label: str, session_id: str, client_nonce: str, handshake_key: str, server_pubkey: str) -> bytes:
    return f"{label}\n{session_id}\n{client_nonce}\n{handshake_key}\n{server_pubkey}".encode()


def channel_v2_keys(secret_bytes: bytes, session_id: str, client_nonce: str, public_key_pem: str,
                    server_pubkey: str, label: str = CHANNEL_V2) -> tuple:
    """(client->gateway key, gateway->client key, the confirmation the gateway must send):
    HKDF-SHA256 of the 32 secret bytes, salted with the hash of the handshake transcript.
    Version 3 passes its label and its X25519 key (hex) as the handshake key."""
    import hmac as _hmac
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    salt = hashlib.sha256(channel_transcript(label, session_id, client_nonce, public_key_pem, server_pubkey)).digest()

    def key(direction: str) -> bytes:
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt,
                    info=f"{label} {direction}".encode()).derive(secret_bytes)

    k_c2s, k_s2c = key("c2s"), key("s2c")
    return k_c2s, k_s2c, _hmac.new(k_s2c, f"{label} confirm".encode(), hashlib.sha256).hexdigest()


def channel_v3_seal_secret(secret_bytes: bytes, kem_public_key_hex: str, transcript: bytes) -> bytes:
    """Version 3: the 32 secret bytes sent with HPKE (RFC 9180: DHKEM(X25519, HKDF-SHA256),
    HKDF-SHA256, AES-256-GCM, base mode, single shot, info = the transcript): enc ‖ ciphertext."""
    from cryptography.hazmat.primitives import hpke
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
    suite = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
    return suite.encrypt(secret_bytes, X25519PublicKey.from_public_bytes(bytes.fromhex(kem_public_key_hex)),
                         info=transcript)


class ChannelError(Exception):
    """The encrypted channel could not be set up as required, or a message was not in its place."""


class MalgraSecureChannel:
    """One encrypted session with a gateway (keys in memory only). OAA specs/06.

    Version 2 is offered in every handshake. The gateway then signs the session with its instance
    key, both sides derive one key per direction and the gateway confirms them, and every message
    is bound to the session, its direction, the request it belongs to and its position: nothing
    can be reflected, moved, reordered, or a stream cut short, without an open failing. The
    pre-shared secret is proven, not sent. A gateway that only knows version 1 is served as
    before, unless version 2 is required (`min_version`) or this gateway spoke it before."""

    def __init__(self, base: str, handshake_secret: Optional[str] = None,
                 pinned_fp: Optional[str] = None, pinned_instance: Optional[str] = None,
                 min_version: int = 1) -> None:
        self.base = base.rstrip("/")
        self.handshake_secret = handshake_secret
        self.pinned_fp = pinned_fp
        self.pinned_instance = pinned_instance
        self.min_version = int(min_version or 1)
        self.host = _host_of(self.base)
        self.pinned: bool = False
        self.server_authed: bool = False        # ed25519 instance-key verified
        self.instance_pubkey: Optional[str] = None
        self.session_id: Optional[str] = None
        self.version: int = 1
        self._aead = None                       # version 1: one key
        self._c2s = None                        # version 2: client -> gateway
        self._s2c = None                        # version 2: gateway -> client
        # Refuse plaintext http to a non-loopback host before any network I/O.
        _enforce_https(self.base)

    @property
    def ready(self) -> bool:
        return self.session_id is not None and (self._aead is not None or self._c2s is not None)

    def _needs_v2(self) -> bool:
        """Version 2 is required by configuration, or this gateway spoke it (or 3) before: then a
        version 1 answer is a downgrade, whoever caused it."""
        if self.min_version >= 2:
            return True
        return _load_keystore().get(f"channel:{self.host or 'default'}") in ("2", "3")

    def handshake(self) -> None:
        import hmac as _hmac
        client_nonce, ts = secrets.token_hex(16), int(time.time())
        hello = {"versions": [3, 2], "client_nonce": client_nonce, "ts": ts}
        if self.handshake_secret:
            # proven, not sent: an HMAC over this handshake's nonce and time, with the label of the
            # highest version offered
            hello["proof"] = channel_v2_proof(self.handshake_secret, client_nonce, ts, CHANNEL_V3)
        r = requests.post(f"{self.base}/secure/handshake", json=hello, timeout=30)
        if r.status_code == 401 and self.handshake_secret:
            # a gateway that knows version 2 but not 3 checks the proof with the version 2 label
            hello = {"versions": [2], "client_nonce": secrets.token_hex(16), "ts": ts}
            client_nonce = hello["client_nonce"]
            hello["proof"] = channel_v2_proof(self.handshake_secret, client_nonce, ts)
            r = requests.post(f"{self.base}/secure/handshake", json=hello, timeout=30)
        if r.status_code == 401 and self.handshake_secret and not self._needs_v2():
            # a gateway that only knows version 1 looks for the secret itself
            r = requests.post(f"{self.base}/secure/handshake", json={"secret": self.handshake_secret}, timeout=30)
        r.raise_for_status()
        j = r.json()
        version = j.get("version") if j.get("version") in (2, 3) else 1
        if version < 3 and self._needs_v3():
            raise ChannelError("the gateway did not offer channel version 3, which is required here or "
                               "which it spoke before — possible downgrade")
        if version < 2 and self._needs_v2():
            raise ChannelError("the gateway did not offer channel version 2, which is required here or "
                               "which it spoke before — possible downgrade")
        self.session_id = j["session_id"]
        if version == 3:
            return self._finish_v3(j, client_nonce)
        pem_bytes = j["public_key"].encode()
        pub = serialization.load_pem_public_key(pem_bytes)
        if pub.key_size < 2048:
            raise Exception("malgra server RSA key too small (key_size < 2048)")
        if j.get("server_sig") and j.get("server_pubkey"):
            # The gateway's instance key signs its ephemeral RSA key; in version 2 it signs the
            # session with it. Pin the instance key + verify the signature (closes the MITM gap).
            signed = (f"{CHANNEL_V2}\n{self.session_id}\n".encode() + pem_bytes) if version == 2 else pem_bytes
            self.pinned, self.instance_pubkey = _verify_server_identity(
                signed, self.host, j["server_sig"], j["server_pubkey"], self.pinned_instance,
                base=self.base)
            self.server_authed = True
        else:
            if self.pinned_instance or cached_instance_pubkey(self.host):
                # An instance key is pinned, in the configuration or on first use, so the gateway must
                # sign its handshake with it (OAA specs/06 §1). An unsigned answer is not a reason to
                # fall back to the weaker pin on the handshake's own RSA key.
                raise ChannelError("the gateway did not sign its handshake although its instance key is "
                                   "pinned — possible man in the middle")
            # Legacy malgra without attestation: pin the (ephemeral) RSA key TOFU/config.
            self.pinned = _verify_pubkey(pub, self.host, self.pinned_fp)
            self.server_authed = False
        secret_bytes = os.urandom(32)
        wrapped = pub.encrypt(secret_bytes, padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
        r = requests.post(f"{self.base}/secure/handshake/finish", json={
            "session_id": self.session_id,
            "cipher": base64.b64encode(wrapped).decode()}, timeout=30)
        r.raise_for_status()
        if version == 2:
            k_c2s, k_s2c, want = channel_v2_keys(secret_bytes, self.session_id, client_nonce,
                                                 j["public_key"], j.get("server_pubkey") or "")
            try:
                got = str(r.json().get("confirm") or "")
            except ValueError:
                got = ""
            if not _hmac.compare_digest(got, want):
                self.session_id = None
                raise ChannelError("the gateway did not confirm the session keys")
            self._c2s, self._s2c, self._aead, self.version = AESGCM(k_c2s), AESGCM(k_s2c), None, 2
            store = _load_keystore()
            if store.get(f"channel:{self.host or 'default'}") != "2":
                store[f"channel:{self.host or 'default'}"] = "2"      # from now on, nothing less
                _save_keystore(store)
        else:
            self._aead, self._c2s, self._s2c, self.version = AESGCM(secret_bytes), None, None, 1

    def _finish_v3(self, j: dict, client_nonce: str) -> None:
        """Version 3: the gateway's X25519 key, signed for this session by its instance key; the
        secret sent to it with HPKE; the keys derived and confirmed as in version 2."""
        import hmac as _hmac
        kem = str(j.get("kem_public_key") or "").lower()
        if len(kem) != 64 or not j.get("server_sig") or not j.get("server_pubkey"):
            raise ChannelError("the gateway's version 3 handshake is incomplete (no signed X25519 key)")
        signed = f"{CHANNEL_V3}\n{self.session_id}\n{kem}".encode()
        self.pinned, self.instance_pubkey = _verify_server_identity(
            signed, self.host, j["server_sig"], j["server_pubkey"], self.pinned_instance, base=self.base)
        self.server_authed = True
        server_pub = j.get("server_pubkey") or ""
        transcript = channel_transcript(CHANNEL_V3, self.session_id, client_nonce, kem, server_pub)
        secret_bytes = os.urandom(32)
        r = requests.post(f"{self.base}/secure/handshake/finish", json={
            "session_id": self.session_id,
            "cipher": base64.b64encode(channel_v3_seal_secret(secret_bytes, kem, transcript)).decode()}, timeout=30)
        r.raise_for_status()
        k_c2s, k_s2c, want = channel_v2_keys(secret_bytes, self.session_id, client_nonce, kem, server_pub,
                                             label=CHANNEL_V3)
        try:
            got = str(r.json().get("confirm") or "")
        except ValueError:
            got = ""
        if not _hmac.compare_digest(got, want):
            self.session_id = None
            raise ChannelError("the gateway did not confirm the session keys")
        self._c2s, self._s2c, self._aead, self.version = AESGCM(k_c2s), AESGCM(k_s2c), None, 3
        store = _load_keystore()
        if store.get(f"channel:{self.host or 'default'}") != "3":
            store[f"channel:{self.host or 'default'}"] = "3"          # from now on, nothing less
            _save_keystore(store)

    def _needs_v3(self) -> bool:
        if self.min_version >= 3:
            return True
        return _load_keystore().get(f"channel:{self.host or 'default'}") == "3"

    @property
    def _label(self) -> str:
        return CHANNEL_V3 if self.version == 3 else CHANNEL_V2

    # --- messages -------------------------------------------------------------------------

    def seal_request(self, pt: bytes) -> tuple:
        """(sealed request, its nonce). The answer is bound to that nonce in version 2."""
        nonce = os.urandom(12)
        if self.version >= 2:
            aad = f"{self._label}\n{self.session_id}\nc2s".encode()
            return nonce + self._c2s.encrypt(nonce, pt, aad), nonce
        return nonce + self._aead.encrypt(nonce, pt, None), nonce

    def open_response(self, blob: bytes, request_nonce: bytes, index: int = 0, last: bool = True) -> bytes:
        """Open frame `index` of the answer to the request with `request_nonce`. In version 2 it
        opens only as exactly that: another request's answer, another position, or a frame that
        is not the last passed off as the last, raises."""
        if self.version >= 2:
            aad = (f"{self._label}\n{self.session_id}\ns2c\n".encode() + request_nonce
                   + struct.pack(">I", index) + (b"\x01" if last else b"\x00"))
            return self._s2c.decrypt(blob[:12], blob[12:], aad)
        return self._aead.decrypt(blob[:12], blob[12:], None)

    def seal(self, pt: bytes) -> bytes:
        return self.seal_request(pt)[0]

    def open(self, blob: bytes) -> bytes:
        """Version 1 only (a version 2 answer needs the request it belongs to: `open_response`)."""
        return self._aead.decrypt(blob[:12], blob[12:], None)


_CHANNELS: dict[str, MalgraSecureChannel] = {}


def get_channel(base: str, handshake_secret: Optional[str],
                pinned_fp: Optional[str] = None,
                pinned_instance: Optional[str] = None, min_version: int = 1) -> MalgraSecureChannel:
    ch = _CHANNELS.get(base)
    if ch is None:
        ch = MalgraSecureChannel(base, handshake_secret, pinned_fp=pinned_fp,
                                 pinned_instance=pinned_instance, min_version=min_version)
        _CHANNELS[base] = ch
    if not ch.ready:
        ch.handshake()
    global _LAST_PINNED
    _LAST_PINNED = ch.pinned
    return ch


def reset_channel(base: str) -> None:
    _CHANNELS.pop(base, None)


class _ByteStream:
    """Serve exact byte counts from an iterator of response chunks."""
    def __init__(self, chunks: Iterator[bytes]) -> None:
        self._it = iter(chunks)
        self._buf = b""

    def read_exact(self, n: int) -> Optional[bytes]:
        while len(self._buf) < n:
            try:
                self._buf += next(self._it)
            except StopIteration:
                return None
        out, self._buf = self._buf[:n], self._buf[n:]
        return out


def _iter_sse_lines(channel: MalgraSecureChannel, response, request_nonce: bytes = b"") -> Iterator[str]:
    """Decrypt length-prefixed frames -> reassembled SSE text -> yield lines.

    Version 2: frames are numbered and the stream ends with one empty frame marked last. A frame
    out of place does not open, and a stream that ends without its last frame was cut short:
    both raise ChannelError instead of passing for a complete answer."""
    bs = _ByteStream(response.iter_content(chunk_size=8192))
    text = ""
    v2 = channel.version >= 2
    index, closed = 0, False
    while True:
        hdr = bs.read_exact(4)
        if hdr is None:
            break
        (n,) = struct.unpack(">I", hdr)
        blob = bs.read_exact(n)
        if blob is None:
            break
        if not v2:
            text += channel.open(blob).decode("utf-8", "replace")
        else:
            if closed:
                raise ChannelError("the encrypted stream went on after its last frame")
            try:
                chunk = channel.open_response(blob, request_nonce, index, last=False)
            except Exception:
                try:
                    chunk = channel.open_response(blob, request_nonce, index, last=True)
                    closed = True
                except Exception:
                    raise ChannelError(f"frame {index} of the encrypted stream is not in its place "
                                       "(reordered, replayed or altered)") from None
            index += 1
            text += chunk.decode("utf-8", "replace")
        while "\n" in text:
            line, text = text.split("\n", 1)
            yield line
    if v2 and not closed:
        raise ChannelError("the encrypted stream ended without its last frame: it was cut short")
    if text:
        yield text


def request(base: str, url: str, payload: dict, bearer: str, handshake_secret: Optional[str],
            *, stream_callback=None, cancel_flag=None, render_queue=None,
            stream_consumer: Callable, parse_unary: Callable,
            pubkey_sha256: Optional[str] = None,
            instance_pubkey: Optional[str] = None,
            attestation: Optional[str] = None,
            channel_min: int = 2, accept_hosted: bool = False,
            require_receipt: bool = False, audit_passes: Optional[bool] = None,
            policy_of: Optional[Callable] = None) -> dict:
    """Send an encrypted OpenAI request to malgra and return {content, usage,
    stop_reason}. Re-handshakes once on an expired-session 401.

    `require_receipt` (`malgra_require_receipt`): an answer without a verified receipt bound to
    this request raises ReceiptRefused before any of it is opened or streamed. `audit_passes`: the
    caller's verified statement says every allowed request is recorded (cached_audit_passes).

    `instance_pubkey` pins malgra's ed25519 instance identity key (server authentication
    server-authenticated channel); `pubkey_sha256` pins the legacy ephemeral RSA
    key for malgra instances without attestation. Without either, the channel
    trusts-on-first-use (cached per host)."""
    if requests is None or not HAS_CRYPTO:
        raise Exception("malgra secure channel requires requests + cryptography")
    _enforce_https(base)

    def _send():
        ch = get_channel(base, handshake_secret, pinned_fp=pubkey_sha256,
                         pinned_instance=instance_pubkey, min_version=channel_min)
        # OAA specs/00 §2.1: each header under its OAA- name and its earlier name, same value
        headers = {"Content-Type": "application/octet-stream", **_hdr.both("Session", ch.session_id)}
        inner = {}
        if bearer:
            inner["Authorization"] = f"Bearer {bearer}"
        if attestation:
            # Its integrity comes from its own signature + body hash binding, which covers the
            # plaintext malgra decrypts server-side.
            inner.update(_hdr.both("Attestation", attestation))
        raw = json.dumps(payload).encode()
        if ch.version >= 3:
            # version 3: the bearer and the attestation travel sealed, not in headers
            raw = json.dumps({"headers": {k.lower(): v for k, v in inner.items()},
                              "body_b64": base64.b64encode(raw).decode()}).encode()
        else:
            headers.update(inner)
        body, nonce = ch.seal_request(raw)
        return ch, nonce, requests.post(url, data=body, headers=headers, stream=True, timeout=120)

    ch, req_nonce, r = _send()
    if r.status_code == 401 and "session" in r.text.lower():
        reset_channel(base)
        ch, req_nonce, r = _send()
    if r.status_code != 200:
        detail = r.text[:300]
        try:
            sealed = (_hdr.get(r.headers, "Encrypted") or "").lower() == "unary"
        except HeaderConflict:
            sealed = False
        if sealed:
            # a refusal from inside the gateway (auth, policy) comes back sealed, with its status
            try:
                detail = ch.open_response(r.content, req_nonce, 0, True).decode("utf-8", "replace")[:300]
            except Exception:
                detail = "(sealed answer that does not open as the answer to this request)"
        # A refusal carries a receipt too: verified, kept and counted like an answer's (specs/14 §1)
        problem = check_refusal(r.headers, r.status_code, instance_pubkey=ch.instance_pubkey,
                                pinned_instance=instance_pubkey, host=ch.host, base=base,
                                request=payload, audit_passes=audit_passes, policy_of=policy_of)
        raise Exception(refusal_message(f"malgra error {r.status_code}: {detail}", problem,
                                        require_receipt))

    # Governance headers (PII count/kinds, route, sandbox, profile, tenant) + the signed
    # receipt, verified against the instance key the handshake just authenticated.
    try:
        record_response_headers(r.headers, instance_pubkey=ch.instance_pubkey,
                                pinned_instance=instance_pubkey, host=ch.host, request=payload,
                                accept_hosted=accept_hosted, require_receipt=require_receipt,
                                audit_passes=audit_passes, policy_of=policy_of)
    except GatewayRefused as e:
        try:                                       # the gateway's own words, opened as this answer
            if (_hdr.get(r.headers, "Encrypted") or "unary").lower() == "stream":
                e.detail = refusal_text("\n".join(_iter_sse_lines(ch, r, req_nonce)))
            else:
                e.detail = refusal_text(ch.open_response(r.content, req_nonce, 0, True))
        except Exception:
            pass
        _close(r)
        raise
    except (ReceiptRefused, HeaderConflict):
        _close(r)                                  # nothing of the answer is opened or shown
        raise

    marker = (_hdr.get(r.headers, "Encrypted") or "unary").lower()
    if marker == "stream":
        return stream_consumer(_iter_sse_lines(ch, r, req_nonce), stream_callback=stream_callback,
                               cancel_flag=cancel_flag, render_queue=render_queue)

    # unary: the whole body is one nonce||ciphertext blob of the full chat JSON; in version 2 it
    # opens only as the complete answer to exactly this request
    try:
        data = json.loads(ch.open_response(r.content, req_nonce, 0, True))
    except ChannelError:
        raise
    except Exception as e:
        if ch.version >= 2:
            raise ChannelError("the gateway's answer is not the answer to this request "
                               "(altered, replayed or from another request)") from e
        raise
    result = parse_unary(data)
    if render_queue is not None:
        txt = "".join(b.get("text", "") for b in result.get("content", []) if b.get("type") == "text")
        if txt:
            render_queue.put(("text", txt))
        render_queue.put(("done", None))
    return result


# --- /receipts: the kept receipts, and auditing a ledger against them --------------------------

def _receipt_body(receipt: str) -> Optional[dict]:
    """A kept receipt's body, for counting only: every kept receipt was verified when kept."""
    try:
        b64 = receipt.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4)))
    except Exception:
        return None


def _cmd_receipts(args, ctx) -> None:
    """/receipts                      how many receipts are kept, per gateway
    /receipts audit <ledger.jsonl> --pubkey <hex> [--host <h>] [--slice | --tenant <id>] [--rotations <file>]
    /receipts posture <attestation.json> --pubkey <hex> [--host <h>] [--ledger <ledger.jsonl>]

    The checks are OAA's reference verifier (wolfgang/plugins/malgra/oaa_verify.py): hash chain, signatures,
    tenant chains, prev_ts, recorded deletions (specs/12), restores and key rotations.

    `--tenant <id>`: the file is all of that tenant's records (an export of your own account).
    Its own chain is checked for a record left out, and it must reach the head your receipts pin."""
    from . import audit
    parts = (args or "").split()
    if not parts:
        counts: dict[str, int] = {}
        refused: dict[str, int] = {}
        path = audit.receipts_path()
        if path.is_file():
            for line in path.read_text(encoding="utf-8").splitlines():
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                h = rec.get("host") or "?"
                counts[h] = counts.get(h, 0) + 1
                if (_receipt_body(rec.get("receipt") or "") or {}).get("policy") == "block":
                    refused[h] = refused.get(h, 0) + 1
        if not counts:
            ctx.status("no receipts kept yet (they are kept once a gateway's instance key is known)", "")
        else:
            ctx.status("\n".join(f"  {h}: {n} receipt(s)"
                                  + (f", {refused[h]} of them refusals" if refused.get(h) else "")
                                  for h, n in sorted(counts.items()))
                       + f"\n  {path}", "")
        return
    if parts[0] == "audit" and len(parts) >= 2:
        ledger, pubkey, host, gaps, tenant, i = parts[1], "", None, False, None, 2
        rotations_file = None
        while i < len(parts):
            if parts[i] == "--pubkey" and i + 1 < len(parts):
                pubkey, i = parts[i + 1], i + 2
            elif parts[i] == "--host" and i + 1 < len(parts):
                host, i = parts[i + 1], i + 2
            elif parts[i] == "--tenant" and i + 1 < len(parts):
                tenant, i = parts[i + 1], i + 2
            elif parts[i] == "--rotations" and i + 1 < len(parts):
                rotations_file, i = parts[i + 1], i + 2
            elif parts[i] == "--slice":
                gaps, i = True, i + 1
            else:
                i += 1
        if not pubkey and host:
            pubkey = pinned_instance_pubkey(host) or ""
        if not pubkey:
            ctx.status("give the gateway's instance key: --pubkey <hex> (or --host <h> for a pinned one)", "error")
            return
        try:
            lines = Path(ledger).expanduser().read_text(encoding="utf-8").splitlines()
        except OSError as e:
            ctx.status(f"cannot read {ledger}: {e}", "error")
            return
        rotations = None
        if rotations_file:
            try:
                rotations = audit.load_rotations(Path(rotations_file).expanduser().read_text(encoding="utf-8"))
            except (OSError, ValueError, audit.AuditError) as e:
                ctx.status(f"cannot read {rotations_file}: {e}", "error")
                return
        rep = audit.audit_receipts(lines, audit.kept_receipts(host), pubkey, allow_gaps=gaps, tenant=tenant,
                                   rotations=rotations)
        head = (f"{'✓' if rep.ok else '✗'} {rep.checked} receipt(s) match the ledger, "
                f"{rep.tenant_checked} match the tenant's own chain, {rep.skipped} "
                f"without a pinned head, {rep.not_checkable} not checkable in this slice; "
                f"{rep.records_checked} with the ledger holding exactly the records they count")
        extra = []
        if rep.before_retained:
            extra.append(f"  {rep.before_retained} receipt(s) pin a head the gateway deleted under its "
                         "retention period (signature checked, head not checkable)")
        if rep.lost_in_restore:
            extra.append(f"  {rep.lost_in_restore} receipt(s) pin a record that a recorded restore lost")
        if rep.tenant_range:
            extra.append(f"  tenant {tenant}: complete from tseq {rep.tenant_range[0]} to {rep.tenant_range[1]}")
        if rep.ok:
            led = audit.verify_ledger(lines, pubkey, gaps, tenant, rotations)
            if led.pruned:
                extra.append(f"  retention: the ledger starts at seq {led.first_seq}, after a recorded deletion "
                             f"under a {led.pruned[1]}-day period")
            extra += [f"  note: {n}" for n in led.notes[:10]]
        ctx.status("\n".join([head] + extra + [f"  {p}" for p in rep.problems[:20]]), "success" if rep.ok else "error")
        return
    if parts[0] == "posture" and len(parts) >= 2:
        _cmd_receipts_posture(parts[1:], ctx)
        return
    if parts[0] == "policy":
        _cmd_receipts_policy(ctx)
        return
    ctx.status("usage: /receipts | /receipts policy | /receipts audit <ledger.jsonl> --pubkey <hex> [--host <h>] "
               "[--slice | --tenant <id>] [--rotations <file>] | /receipts posture <attestation.json> "
               "--pubkey <hex> [--ledger <ledger.jsonl>]", "")


def _cmd_receipts_policy(ctx) -> None:
    """/receipts policy: the policy the current gateway model's verified statement says governs you,
    its hash (what your receipts must name) and, when the gateway gives it, the document itself."""
    try:
        from wolfgang import app
        cm = app.get_custom_model(app.MODEL) or {}
    except Exception:
        cm = {}
    if cm.get("backend") != "malgra":
        ctx.status("the current model is not a gateway model", "")
        return
    pol = statement_policy(cm, refresh=True)
    if not pol:
        st = governance_statement(cm)
        why = ((st or {}).get("_problem") or "its statement does not name a policy") if st else \
            "the gateway offers no governance statement"
        ctx.status(f"no policy to show: {why}", "")
        return
    out = [f"  policy hash: {pol['hash']} (your receipts must name it)"]
    if "document" in pol:
        out.append("  the document, as the gateway applies it to you (its hash checked):")
        out += ["    " + ln for ln in json.dumps(pol["document"], indent=2, sort_keys=True).splitlines()]
    else:
        out.append("  the gateway gives the hash only, not the document")
    ctx.status("\n".join(out), "success")


def _cmd_receipts_posture(parts, ctx) -> None:
    """/receipts posture <attestation.json> --pubkey <hex> [--host <h>] [--ledger <ledger.jsonl>]:
    a posture attestation against the pinned instance key (OAA specs/02 §2), and with the ledger,
    that it is bound to the ledger's head and names the config the ledger last recorded."""
    from . import audit
    doc_file, pubkey, host, ledger, i = parts[0], "", None, None, 1
    while i < len(parts):
        if parts[i] in ("--pubkey", "--host", "--ledger") and i + 1 < len(parts):
            val = parts[i + 1]
            if parts[i] == "--pubkey":
                pubkey = val
            elif parts[i] == "--host":
                host = val
            else:
                ledger = val
            i += 2
        else:
            i += 1
    if not pubkey and host:
        pubkey = pinned_instance_pubkey(host) or ""
    if not pubkey:
        ctx.status("give the gateway's instance key: --pubkey <hex> (or --host <h> for a pinned one)", "error")
        return
    try:
        doc = json.loads(Path(doc_file).expanduser().read_text(encoding="utf-8"))
        lines = Path(ledger).expanduser().read_text(encoding="utf-8").splitlines() if ledger else None
    except (OSError, ValueError) as e:
        ctx.status(f"cannot read the files: {e}", "error")
        return
    try:
        body = audit.verify_posture(doc, pubkey)
        notes = audit.check_posture_ledger(body, lines, pubkey) if lines is not None else []
    except audit.AuditError as e:
        ctx.status(f"✗ {e}", "error")
        return
    out = [f"✓ posture attestation of {body.get('instance_id') or 'the gateway'} verifies with the pinned key"]
    if lines is not None:
        out.append("  bound to the ledger" + (" (with notes)" if notes else ""))
    out += [f"  note: {n}" for n in notes]
    ctx.status("\n".join(out), "success")



def register(host=None) -> None:
    if host is not None and hasattr(host, "add_cli_command"):
        host.add_cli_command("receipts", _cmd_receipts,
                             help="kept gateway receipts; audit a ledger against them")
