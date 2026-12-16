"""Signing for the guard service: canonical JSON, the binding hashes, RS256 tokens, key pairs.

`canonical_json` / `sha256_of` are the same contract as plugins/malgra (sorted keys, compact
separators, raw UTF-8 — `ensure_ascii=False` is load-bearing: Malgra's serde_json never escapes
non-ASCII). Malgra's per-caller keys are RS256 with at least 2048 bits; `init_key` makes 3072.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import time
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

TOKEN_TTL_SECS = 120          # Malgra's [profile_resolver.attestation] max_token_age_secs default


def canonical_json(obj) -> str:
    from wolfgang.core.jcs import canonical
    return canonical(obj)


def sha256_of(obj) -> str:
    """Hex SHA-256 of `obj` as canonical JSON (Malgra recomputes it from the parsed body)."""
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def load_private_key(path) -> bytes:
    return Path(path).expanduser().read_bytes()


def public_pem(private_pem: bytes) -> str:
    key = serialization.load_pem_private_key(private_pem, password=None)
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def fingerprint(public_key_pem: str) -> str:
    """sha256 over the DER SubjectPublicKeyInfo — what the platform shows back on registration."""
    pub = serialization.load_pem_public_key(public_key_pem.encode())
    der = pub.public_bytes(serialization.Encoding.DER,
                           serialization.PublicFormat.SubjectPublicKeyInfo)
    return "sha256:" + hashlib.sha256(der).hexdigest()


def init_key(path, bits: int = 3072) -> str:
    """Write a new RSA private key (0600) to `path`; return the public key PEM. Refuses to
    overwrite an existing key: replacing it silently would break every registration."""
    path = Path(path).expanduser()
    if path.exists():
        raise FileExistsError(f"{path} exists; remove it first to make a new key")
    path.parent.mkdir(parents=True, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)
    return public_pem(pem)


def sign(private_pem: bytes, guard_id: str, audience, claims: dict, ttl: int = TOKEN_TTL_SECS,
         typ: str | None = None) -> str:
    """An RS256 token: sub/aud/iat/exp/jti plus `claims` (prompt_sha256, output_sha256, model,
    checks). `aud` is the first configured audience (Malgra checks it against a literal list)."""
    now = int(time.time())
    body = {"sub": guard_id, "iat": now, "exp": now + int(ttl), "jti": secrets.token_hex(16)}
    aud = audience[0] if isinstance(audience, (list, tuple)) and audience else audience
    if aud:
        body["aud"] = aud
    body.update(claims)
    tok = jwt.encode(body, private_pem, algorithm="RS256", headers={"typ": typ} if typ else None)
    return tok.decode() if isinstance(tok, bytes) else tok
