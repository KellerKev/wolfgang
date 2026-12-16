"""In-container sandbox detection.

The podman launcher sets the detection contract: ``WOLFGANG_SANDBOX`` /
``WOLFGANG_SANDBOX_HASH`` env vars plus a marker file mounted read-only at
``/etc/wolfgang/sandbox.json`` (override via ``WOLFGANG_SANDBOX_MARKER``).
The env var alone is trivial for an agent to unset in child processes; the
ro marker in a root-owned path cannot be rewritten from inside — on conflict
the marker wins and ``marker_verified`` says whether it was found.

The sandbox key (OAA specs/05 §3). When the launcher bound its voucher to a
sandbox key, the private half is mounted read-only at ``/etc/wolfgang/sandbox-key``
(``WOLFGANG_SANDBOX_KEY``). ``load_sandbox_key`` reads it once, at start, keeps it
in memory only, marks this process as not dumpable (so a process the agent starts
cannot read the key out of its memory) and tells the launcher, which then empties
the file. ``sandbox_proof`` signs the proof that goes into each attestation.

This module is app-free and import-cheap; the status is cached at first call.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

DEFAULT_MARKER_PATH = "/etc/wolfgang/sandbox.json"
# Must match sandbox/launcher.py::VOUCHER_MOUNT — the launcher also exports
# WOLFGANG_SANDBOX_VOUCHER, but voucher discovery must not depend on the env
# var surviving (env can be dropped by intermediate exec layers; the ro mount can't).
DEFAULT_VOUCHER_PATH = "/etc/wolfgang/sandbox-voucher"
# Must match sandbox/launcher.py::SANDBOX_KEY_MOUNT and KEY_LOADED_MARKER.
DEFAULT_KEY_PATH = "/etc/wolfgang/sandbox-key"
KEY_LOADED_MARKER = ".sandbox-key-loaded"
SANDBOX_PROOF_TAG = "oaa-sandbox-proof-v1"

_cached: dict | None = None
_resolved = False
_sandbox_key = None          # the loaded ed25519 private key, never written anywhere
_key_resolved = False


def get_sandbox_status() -> dict | None:
    """Sandbox posture, or None when not sandboxed.

    Keys: profile, network_mode, profile_sha256, read_only, started_at,
    marker_verified, and voucher_path when a launcher voucher is mounted."""
    global _cached, _resolved
    if _resolved:
        return _cached
    _resolved = True
    _cached = _detect()
    return _cached


def _detect() -> dict | None:
    env_profile = os.environ.get("WOLFGANG_SANDBOX") or None
    marker = _read_marker()
    if marker is None and env_profile is None:
        return None

    status: dict = {
        "profile": env_profile,
        "network_mode": None,
        "profile_sha256": os.environ.get("WOLFGANG_SANDBOX_HASH") or None,
        "read_only": None,
        "started_at": None,
        "marker_verified": marker is not None,
    }
    if marker is not None:
        # The read-only marker is the authoritative source on conflict.
        status["profile"] = marker.get("profile") or env_profile
        status["network_mode"] = marker.get("network_mode")
        status["profile_sha256"] = marker.get("profile_sha256") or status["profile_sha256"]
        status["read_only"] = marker.get("read_only")
        status["started_at"] = marker.get("started_at")

    voucher_path = os.environ.get("WOLFGANG_SANDBOX_VOUCHER", DEFAULT_VOUCHER_PATH)
    if Path(voucher_path).is_file():
        status["voucher_path"] = voucher_path
    return status


def _read_marker() -> dict | None:
    path = os.environ.get("WOLFGANG_SANDBOX_MARKER", DEFAULT_MARKER_PATH)
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def sandbox_key_path() -> str:
    return os.environ.get("WOLFGANG_SANDBOX_KEY", DEFAULT_KEY_PATH)


def _not_dumpable() -> None:
    """Linux: no core dump of this process, and no other process of the same user may read its
    memory or attach to it. Children the agent starts are separate processes and unaffected."""
    try:
        import ctypes
        PR_SET_DUMPABLE = 4
        ctypes.CDLL(None, use_errno=True).prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)
    except Exception:
        pass


def load_sandbox_key() -> bool:
    """Load the sandbox key once (call at start, before any tool can run). Returns True when
    this process holds a sandbox key. After loading, the launcher is told through the state
    directory and empties the key file, so the key then exists in this process only."""
    global _sandbox_key, _key_resolved
    if _key_resolved:
        return _sandbox_key is not None
    _key_resolved = True
    try:
        seed_hex = Path(sandbox_key_path()).read_text(encoding="utf-8").strip()
        if not seed_hex:
            return False
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        _sandbox_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))
    except (OSError, ValueError, ImportError):
        return False
    _not_dumpable()
    run_id = os.environ.get("WOLFGANG_SANDBOX_RUN", "")
    if run_id:
        try:
            home = Path(os.environ.get("WOLFGANG_HOME", "~/.wolfgang")).expanduser()
            (home / KEY_LOADED_MARKER).write_text(run_id + "\n", encoding="utf-8")
        except OSError:
            pass          # the launcher then keeps the file until the container ends
    return True


def sandbox_proof(jti: str, prompt_sha256: str | None, mcp) -> str | None:
    """The sandbox proof for one attestation (hex), or None when this process holds no sandbox
    key. Signs `oaa-sandbox-proof-v1 LF jti LF prompt_sha256 LF canonical_sha256(mcp)`."""
    if not load_sandbox_key():
        return None
    from wolfgang.core.jcs import canonical
    mcp_hash = hashlib.sha256(canonical(mcp if mcp is not None else []).encode("utf-8")).hexdigest()
    msg = "\n".join([SANDBOX_PROOF_TAG, jti or "", prompt_sha256 or "", mcp_hash]).encode("utf-8")
    return _sandbox_key.sign(msg).hex()


def read_voucher() -> str | None:
    """The launcher-signed sandbox voucher (verbatim token string), if mounted."""
    status = get_sandbox_status()
    if not status or "voucher_path" not in status:
        return None
    # The launcher issues the voucher anew every few minutes, writing over the mounted file
    # (sandbox/launcher.py refresh_voucher). A read that meets the write half-way is read again.
    token = None
    for _ in range(3):
        try:
            token = Path(status["voucher_path"]).read_text(encoding="utf-8").strip() or None
        except OSError:
            return None
        if token is None or _voucher_shaped(token):
            return token
        time.sleep(0.05)
    return token


def voucher_expired(token: str, now: int | None = None) -> bool:
    """True when the voucher no longer verifies by time: OAA specs/05 §2 step 4 requires `now`
    before `exp`, with no leeway. A voucher whose `exp` cannot be read counts as expired: `exp`
    is a required field (05 §1), and a voucher without one never verifies. Only the time is
    checked here; the signature is the gateway's to verify. An agent that holds only an expired
    voucher sends its attestation without `env.sandbox` (05 §3)."""
    import base64
    try:
        b64 = token.split(".")[1]
        body = json.loads(base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4)))
    except (AttributeError, IndexError, ValueError):
        return True
    exp = body.get("exp") if isinstance(body, dict) else None
    if isinstance(exp, bool) or not isinstance(exp, (int, float)):
        return True
    return int(now if now is not None else time.time()) >= exp


def _voucher_shaped(token: str) -> bool:
    """`sbx1.<base64url JSON>.<128 hex>`: whole, not a file caught while it was rewritten."""
    import base64
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != "sbx1" or len(parts[2]) != 128:
        return False
    try:
        json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
        bytes.fromhex(parts[2])
    except ValueError:
        return False
    return True
