"""Launcher-signed sandbox vouchers.

The launcher (host-side, OUTSIDE the container) mints a short-lived ed25519
voucher describing the profile it actually launched. Wolfgang-in-container
forwards the voucher verbatim inside its attestation; malgra verifies the
launcher signature. The private key is never mounted into the container, so a
compromised in-container agent can only tell the truth about its cage — it
cannot mint evidence of a cage that doesn't exist.

Format (same family as malgra receipts, all primitives shared):
    sbx1.<base64url(canonical_json, no padding)>.<hex ed25519 sig>
Body: {v, launcher, agent, profile, network_mode, egress, ingress, readonly,
       config_hash, iat, exp} plus, when the launcher provides them, `cnf` and
`image` — canonical JSON is RFC 8785 (OAA specs/05, vectors/sandbox-voucher.json).

The sandbox key (OAA specs/05 §3). For each container the launcher creates a
fresh ed25519 key pair, writes the public key into the voucher as `cnf` and
hands the private key only to that container. For every attestation the agent
signs, with that key,

    oaa-sandbox-proof-v1 LF <jti> LF <prompt_sha256> LF <canonical_sha256(mcp)>

and sends the signature as `env.sandbox.proof`. A gateway accepts a voucher
that names a sandbox key only with a valid proof for the attestation it travels
in, so a voucher and an agent key copied out of the container are not enough
to attest from outside it. `image` is the digest of the image that was started.
"""
from __future__ import annotations

import base64
import os
import stat
import time
from pathlib import Path

VOUCHER_PREFIX = "sbx1"
# How long a voucher this launcher issues is valid. Short, so that a voucher outlives its container
# by minutes, not hours (OAA specs/05 §3); the launcher issues a new one every REFRESH_SECS while
# the container runs, a third of the lifetime, so two refreshes can fail before the voucher lapses.
DEFAULT_TTL_SECS = 900
REFRESH_SECS = DEFAULT_TTL_SECS // 3
# The longest lifetime a verifier accepts by default (OAA specs/05 §2 step 4).
MAX_LIFETIME_SECS = 86400
SANDBOX_PROOF_TAG = "oaa-sandbox-proof-v1"
# The fields of the enforced posture that `config_hash` covers (OAA specs/05 §1).
POSTURE_FIELDS = ("profile", "network_mode", "egress", "ingress", "readonly")


def canonical_json(obj) -> str:
    from wolfgang.core.jcs import canonical
    return canonical(obj)


def launcher_key_path() -> Path:
    home = Path(os.environ.get("WOLFGANG_HOME", "~/.wolfgang")).expanduser()
    return home / "sandbox_launcher.key"


def load_or_create_key():
    """Load (or generate, 0600) the launcher's ed25519 private key.
    Stored as a 32-byte hex seed. Returns the private key object."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    path = launcher_key_path()
    if path.is_file():
        seed = bytes.fromhex(path.read_text().strip())
        return Ed25519PrivateKey.from_private_bytes(seed)
    key = Ed25519PrivateKey.generate()
    from cryptography.hazmat.primitives import serialization

    seed = key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    # Created owner-only from the first byte: never readable by others, even for a moment.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, stat.S_IRUSR | stat.S_IWUSR)
    with os.fdopen(fd, "w") as f:
        f.write(seed.hex() + "\n")
    return key


def public_key_hex(key=None) -> str:
    """Hex public key — paste this into malgra's [policy.sandbox.launchers.<id>]."""
    from cryptography.hazmat.primitives import serialization

    if key is None:
        key = load_or_create_key()
    return key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()


def new_sandbox_key() -> tuple[str, str]:
    """A fresh sandbox key for one container: (private seed hex, public key hex).
    The public half goes into the voucher as `cnf`; the seed goes only into the container."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    seed = key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return seed.hex(), public_key_hex(key)


def sandbox_proof_message(jti: str, prompt_sha256: str | None, mcp) -> bytes:
    """The bytes a sandbox key signs for one attestation (OAA specs/05 §3)."""
    import hashlib
    mcp_hash = hashlib.sha256(canonical_json(mcp if mcp is not None else []).encode("utf-8")).hexdigest()
    return "\n".join([SANDBOX_PROOF_TAG, jti or "", prompt_sha256 or "", mcp_hash]).encode("utf-8")


def sign_sandbox_proof(seed_hex: str, jti: str, prompt_sha256: str | None, mcp) -> str:
    """The sandbox proof for one attestation, as lower-case hex."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))
    return key.sign(sandbox_proof_message(jti, prompt_sha256, mcp)).hex()


def verify_sandbox_proof(voucher_body: dict, claims: dict) -> bool:
    """Mirror of the gateway's check: True when the voucher names a sandbox key and the
    attestation's `env.sandbox.proof` is a valid proof for exactly these claims; False when
    the voucher names no key. Raises ValueError when a required proof is missing or wrong."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    cnf = voucher_body.get("cnf")
    if not cnf:
        return False
    proof = ((claims.get("env") or {}).get("sandbox") or {}).get("proof")
    if not proof:
        raise ValueError("the voucher names a sandbox key but the attestation carries no proof")
    msg = sandbox_proof_message(claims.get("jti") or "", claims.get("prompt_sha256"), claims.get("mcp"))
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(cnf)).verify(bytes.fromhex(proof), msg)
    except (InvalidSignature, ValueError):
        raise ValueError("sandbox proof invalid") from None
    return True


def posture_of(profile: dict) -> dict:
    """The posture this launcher enforces for `profile`, as the voucher states it: the profile's
    name, its network mode, the allowed egress hosts and published ports, sorted, and a read-only
    root filesystem and configuration (the launcher always mounts them so)."""
    net = profile.get("network", {})
    return {
        "profile": profile.get("name", ""),
        "network_mode": net.get("mode", "none"),
        "egress": sorted(str(d) for d in net.get("egress_allow", [])),
        "ingress": sorted(int(str(p).split(":")[0]) for p in net.get("publish", [])),
        "readonly": True,
    }


def posture_hash(posture: dict) -> str:
    """`config_hash` of a voucher: canonical_sha256 of the enforced posture, exactly the fields
    `profile`, `network_mode`, `egress`, `ingress` and `readonly` (OAA specs/05 §1). Anyone holding
    the voucher body can recompute it."""
    import hashlib
    return hashlib.sha256(canonical_json({k: posture[k] for k in POSTURE_FIELDS}).encode("utf-8")).hexdigest()


def mint_voucher(profile: dict, profile_hash: str | None = None, *, agent: str = "wolfgang",
                 launcher_id: str = "default", ttl_secs: int = DEFAULT_TTL_SECS,
                 now: int | None = None, cnf: str | None = None,
                 image: str | None = None) -> str:
    """Sign a voucher for the profile as launched. Reusable within TTL — the
    single-use / request-hash-binding properties come from the enclosing
    attestation JWT and, with `cnf`, from the sandbox proof.

    `config_hash` is the hash of the posture the voucher states (`posture_hash`, OAA specs/05 §1),
    not of the profile file: two profiles that enforce the same posture get the same hash, and a
    verifier can recompute it from the body. `profile_hash` is accepted for callers that still pass
    the file's hash and is not used.

    `cnf` is the public half of the container's sandbox key; `image` the digest
    (`sha256:<64 hex>`) of the image that was started. Both are left out of the
    body when not given."""
    key = load_or_create_key()
    now = int(now if now is not None else time.time())
    posture = posture_of(profile)
    body = {
        "v": 1,
        "launcher": launcher_id,
        "agent": agent,
        **posture,
        "config_hash": posture_hash(posture),
        "iat": now,
        "exp": now + int(ttl_secs),
    }
    if cnf:
        body["cnf"] = cnf
    if image:
        body["image"] = image
    canon = canonical_json(body).encode("utf-8")
    sig = key.sign(canon)
    b64 = base64.urlsafe_b64encode(canon).decode().rstrip("=")
    return f"{VOUCHER_PREFIX}.{b64}.{sig.hex()}"


def verify_voucher(token: str, pubkey_hex: str, *, now: int | None = None,
                   max_age_secs: int = MAX_LIFETIME_SECS) -> dict | None:
    """Python-side verification of OAA specs/05 §2 steps 1 to 4 (mirrors the gateway's verifier;
    used in tests and by anyone consuming vouchers without a gateway): the `sbx1` prefix, a body
    with `"v": 1` and no repeated key, the launcher's signature, and the validity window."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from wolfgang.core.jcs import loads_strict

    try:
        prefix, b64, sig = token.strip().split(".")
        if prefix != VOUCHER_PREFIX:
            return None
        canon = base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4))
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubkey_hex)).verify(
            bytes.fromhex(sig), canon)
        body = loads_strict(canon)
        if not isinstance(body, dict):
            return None
        v = body.get("v")
        if isinstance(v, bool) or v != 1:
            return None                       # a version this verifier does not know (specs/00 §7)
        now = int(now if now is not None else time.time())
        leeway = 60
        if body.get("iat", 0) > now + leeway:
            return None
        if now >= body.get("exp", 0):
            return None
        if body.get("exp", 0) - body.get("iat", 0) > max_age_secs:
            return None
        return body
    except Exception:
        return None
