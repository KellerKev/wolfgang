#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kevin Keller
"""Offline verifier for Open Agent Attestation (OAA): decision records, receipts, posture attestations,
sandbox vouchers, request attestations, evidence packs, witnessed checkpoints, the ledger's Merkle
tree and COSE envelopes.

Implements the verification procedures of the OAA specifications
(../specs) and nothing else: no network access, no gateway code. The only
dependency is `cryptography`.

    python oaa_verify.py ledger audit.jsonl --pubkey <hex> [--allow-gaps | --tenant <id>] [--rotations keys.json]
    python oaa_verify.py receipt '<v1.…>' --pubkey <hex> [--request req.json] [--policy policy.json] [--sent sent.bin]
    python oaa_verify.py audit audit.jsonl --receipts receipts.txt --pubkey <hex> [--tenant <id>]
    python oaa_verify.py attestation attestation.json --pubkey <hex> [--ledger audit.jsonl] [--binary <file>]
    python oaa_verify.py voucher '<sbx1.…>' --launcher <id>=<hex> [--now <unix>]
    python oaa_verify.py request-attestation '<jwt>' --key agent.pub.pem --body body.json \
        [--aud <audience>] [--launcher <id>=<hex>] [--now <unix>]
    python oaa_verify.py request-attestation '<jwt>' --key agent.pub.pem --tool <name> --args args.json
    python oaa_verify.py pack pack.json --pubkey <hex> [--tenant <id>] [--ledger audit.jsonl]
    python oaa_verify.py tree audit.jsonl --pubkey <hex> --checkpoints checkpoints.txt --witness <vkey> [--need 2]
    python oaa_verify.py inclusion proof.json --checkpoint checkpoint.txt --pubkey <hex> [--receipt '<v1.…>']
    python oaa_verify.py consistency proof.json --old old.txt --new new.txt --pubkey <hex>
    python oaa_verify.py cose receipt.cose --pubkey <hex> [--log <log name>]

Exit code 0 means verified; 1 means a check failed (the reason is printed);
2 means the input could not be read.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import sys
import time
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

GENESIS_PREV = "0" * 64
RECEIPT_PREFIX = "v1"
VOUCHER_PREFIX = "sbx1"
CLOCK_LEEWAY_SECS = 60  # voucher iat may be this far in the future (specs/05)


class VerifyError(Exception):
    """A check failed. The message says which one."""


# --------------------------------------------------------------- conventions
MAX_SAFE_INTEGER = 2 ** 53 - 1


def _es_number(x: float) -> str:
    """A double as ECMAScript's Number::toString writes it (RFC 8785 §3.2.2.3)."""
    if x != x or x in (float("inf"), float("-inf")):
        raise VerifyError("NaN and Infinity have no canonical form")
    if x == 0:
        return "0"
    sign, x = ("-" if x < 0 else ""), abs(x)
    mant, _, exp = repr(x).partition("e")          # repr gives the shortest digits that round-trip
    ip, _, fp = mant.partition(".")
    digits = (ip + fp).lstrip("0")
    n = len(ip) + int(exp or 0) - (len(ip + fp) - len(digits))   # digits before the decimal point
    digits = digits.rstrip("0") or "0"
    k = len(digits)
    if k <= n <= 21:
        out = digits + "0" * (n - k)
    elif 0 < n <= 21:
        out = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        out = digits[0] + ("." + digits[1:] if k > 1 else "") + "e" + ("+" if e >= 0 else "-") + str(abs(e))
    return sign + out


def canonical(obj) -> str:
    """Canonical JSON (specs/00 §3): the JSON Canonicalization Scheme, RFC 8785."""
    if obj is None:
        return "null"
    if obj is True:
        return "true"
    if obj is False:
        return "false"
    if isinstance(obj, int):
        if abs(obj) > MAX_SAFE_INTEGER:
            # Every JSON number is a double: such an integer is written as the nearest one.
            try:
                return _es_number(float(obj))
            except OverflowError:
                raise VerifyError("integer too large for a double") from None
        return str(obj)
    if isinstance(obj, float):
        return _es_number(obj)
    if isinstance(obj, str):
        out = json.dumps(obj, ensure_ascii=False)
        try:
            out.encode("utf-8")
        except UnicodeEncodeError:
            raise VerifyError("a string holds a lone surrogate") from None
        return out
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(canonical(v) for v in obj) + "]"
    if isinstance(obj, dict):
        if not all(isinstance(k, str) for k in obj):
            raise VerifyError("object keys must be strings")
        keys = sorted(obj, key=lambda k: k.encode("utf-16-be"))       # by UTF-16 code units
        return "{" + ",".join(canonical(k) + ":" + canonical(obj[k]) for k in keys) + "}"
    raise VerifyError(f"{type(obj).__name__} has no JSON form")


def loads_strict(text: str):
    """Parse JSON that is signed or hashed: an object with a duplicate key is refused, because
    two parsers would read it differently (specs/00 §3)."""
    def pairs(items):
        out = {}
        for k, v in items:
            if k in out:
                raise VerifyError(f"duplicate object key {k!r}")
            out[k] = v
        return out
    return json.loads(text, object_pairs_hook=pairs)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_sha256(obj) -> str:
    return sha256_hex(canonical(obj).encode("utf-8"))


def b64url_decode(s: str) -> bytes:
    s = s.rstrip("=")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


_P = 2 ** 255 - 19
_D = -121665 * pow(121666, -1, _P) % _P


def _small_order(pub: bytes) -> bool:
    """True for an Ed25519 public key of small order (8·A is the identity), or one that is not a
    point on the curve. Such a key verifies signatures nobody made (specs/00 §5)."""
    y = int.from_bytes(pub, "little") & ((1 << 255) - 1)
    sign = pub[31] >> 7
    if y >= _P:
        return True                                   # non-canonical encoding
    x2 = (y * y - 1) * pow(_D * y * y + 1, -1, _P) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * pow(2, (_P - 1) // 4, _P) % _P
    if (x * x - x2) % _P:
        return True                                   # not on the curve
    if x == 0 and sign:
        return True
    if x & 1 != sign:
        x = _P - x

    def add(p, q):
        (x1, y1), (x2_, y2) = p, q
        k = _D * x1 * x2_ * y1 * y2 % _P
        return ((x1 * y2 + x2_ * y1) * pow(1 + k, -1, _P) % _P,
                (y1 * y2 + x1 * x2_) * pow(1 - k, -1, _P) % _P)

    pt = (x, y)
    for _ in range(3):
        pt = add(pt, pt)
    return pt == (0, 1)


def ed25519_ok(pubkey_hex: str, msg: bytes, sig_hex: str) -> bool:
    """Strict Ed25519 verification: canonical encodings only, no small-order keys."""
    try:
        pub = bytes.fromhex(pubkey_hex)
        sig = bytes.fromhex(sig_hex)
        if len(pub) != 32 or len(sig) != 64 or _small_order(pub):
            return False
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


# ------------------------------------------------------- decision records
@dataclass
class LedgerReport:
    ok: bool
    entries: int
    head_seq: int | None = None
    head_hash: str | None = None
    error: str | None = None
    # tenant mode: first and last `tseq` of the tenant's chain in the file (specs/01 §5.3)
    tenant_range: tuple | None = None
    # the instance's key history as far as the file and the given rotation records show it
    keys: list = field(default_factory=list)
    # the `seq` of the file's first record: above 0 after a deletion (specs/12)
    first_seq: int | None = None
    # the deletion the file starts after, as (ts of its record, retention_days) (specs/12 §5.1, §5.2)
    pruned: tuple | None = None
    # what the verifier wants a reader to know without failing (specs/12 §3.1, pending deletions,
    # restores)
    notes: list = field(default_factory=list)
    # OAA 1.3 (specs/01 §7.4): the commitment to its successor that the key at the head is under
    commitment: str | None = None
    # (first seq, last seq, seq of the rotation) of records a rotation after a compromise does not
    # vouch for (specs/01 §7.5)
    not_vouched: list = field(default_factory=list)
    # (key, seq of the rotation, last seq vouched for) of keys reported compromised (specs/01 §7.5)
    compromised: list = field(default_factory=list)


def record_hash(rec: dict) -> str:
    """The hash a record must carry: SHA-256 over its canonical form without `hash`/`sig`."""
    return canonical_sha256({k: v for k, v in rec.items() if k not in ("hash", "sig")})


# ------------------------------------------------------------ key rotation
KEY_ROTATED = "key_rotated"
KEY_COMMITTED = "key_committed"        # specs/01 §7.4
COMMITMENT_STATED = "commitment stated by a key document"   # never a ledger record: see load_rotations
LEDGER_PRUNED = "ledger_pruned"        # specs/12 §4
TENANT_PRUNED = "tenant_pruned"
LEDGER_RESTORED = "ledger_restored"    # specs/01 §3.1
GATEWAY_STARTED = "gateway_started"
CONFIG_CHANGED = "config_changed"
DAY = 86400


@dataclass(frozen=True)
class Rotation:
    """One step of an instance's key history: the record at `seq`, signed with `old`, says that
    every record after it is signed with `new` (specs/01 §7)."""
    seq: int
    old: str
    new: str
    commits: str | None = None   # `next_pubkey_sha256`: the commitment to the key after `new` (§7.4)
    possessed: bool = False      # the new key signed for itself (`possession`, §7.4)
    vouched: int | None = None   # a rotation after a compromise: the last seq vouched for (§7.5)
    ts: int | None = None        # when the record was written: what the old key signs later is undated


def _is_key_hex(s) -> bool:
    return isinstance(s, str) and len(s) == 64 and all(c in "0123456789abcdefABCDEF" for c in s)


def key_commitment(pubkey_hex: str) -> str:
    """What a gateway commits to before it rotates: SHA-256 of the next public key's 32 bytes."""
    return hashlib.sha256(bytes.fromhex(pubkey_hex)).hexdigest()


def possession_message(rec: dict) -> bytes:
    """What the NEW key signs in a rotation record's `possession` (specs/01 §7.4): the whole record
    it takes part in, without `possession`, `hash` and `sig`. Both keys therefore sign the same
    statement: where the rotation stands in the ledger, the commitment for the key after it and
    what is said about a compromise. The holder of the old key alone cannot change any of it."""
    body = {k: v for k, v in rec.items() if k not in ("possession", "hash", "sig")}
    return canonical({"kind": "key_possession", "record": body}).encode("utf-8")


def commitment_of(rec: dict) -> tuple:
    """Read one `key_committed` record on its own: (seq, the key that committed, the hash it
    committed to). Its hash must be the hash of its body and its signature must verify with the
    `pubkey` it names."""
    if not isinstance(rec, dict) or rec.get("action") != KEY_COMMITTED:
        raise VerifyError("not a key_committed record")
    seq, key, nxt = rec.get("seq"), rec.get("pubkey"), rec.get("next_pubkey_sha256")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
        raise VerifyError("commitment record without seq")
    if not (_is_key_hex(key) and _is_key_hex(nxt)):
        raise VerifyError(f"commitment record at seq {seq} names no pubkey / next_pubkey_sha256")
    h, sig = rec.get("hash"), rec.get("sig")
    if not isinstance(h, str) or not isinstance(sig, str) or record_hash(rec) != h.lower():
        raise VerifyError(f"commitment record at seq {seq}: hash mismatch")
    if not ed25519_ok(key, h.encode("ascii"), sig):
        raise VerifyError(f"commitment record at seq {seq} is not signed with the key it names")
    return seq, key.lower(), nxt.lower()


def key_commitments(keys: list, rots: list, records) -> tuple:
    """({key: the hash of its successor it is committed to}, {key: the seq at which that was
    stated}) (specs/01 §7.4), from the rotation records (a rotation commits the key it introduces)
    and from `key_committed` records given apart from a ledger. A commitment that a key document
    states is one the verifier pinned: its seq is -1, before every record. A key has one
    commitment: a second, different one is an error."""
    commits = {r.new: r.commits for r in rots if r.commits is not None}
    since = {r.new: r.seq for r in rots if r.commits is not None}
    for rec in records or []:
        if isinstance(rec, dict) and rec.get("action") == COMMITMENT_STATED:
            # what a key document says of its current key (load_rotations): not a ledger record
            ckey, chash = str(rec.get("pubkey") or "").lower(), str(rec.get("next_pubkey_sha256") or "").lower()
            if not _is_key_hex(ckey) or not _is_key_hex(chash):
                raise VerifyError("the key document's next_pubkey_sha256 is not a hash")
            if ckey in keys:
                if commits.setdefault(ckey, chash) != chash:
                    raise VerifyError("the key document states another commitment for its current key than "
                                      "the records do")
                since[ckey] = -1
        if isinstance(rec, dict) and rec.get("action") == KEY_COMMITTED:
            cseq, ckey, chash = commitment_of(rec)
            if ckey not in keys or keys[sum(1 for r in rots if r.seq < cseq)] != ckey:
                raise VerifyError(f"commitment record at seq {cseq} is not of the key in use there")
            if commits.setdefault(ckey, chash) != chash:
                raise VerifyError(f"commitment record at seq {cseq} commits the key to a second, "
                                  "different successor")
            since[ckey] = min(since.get(ckey, cseq), cseq)
    return commits, since


def _fulfils(r: "Rotation", commitment: str) -> None:
    if key_commitment(r.new) != commitment:
        raise VerifyError(f"rotation at seq {r.seq} goes to another key than the one committed to in advance")
    if not r.possessed:
        raise VerifyError(f"rotation at seq {r.seq} fulfils a commitment without the new key's own signature "
                          "(possession)")


def check_commitments(rots: list, commits: dict) -> None:
    """specs/01 §7.4 rule 2, for every rotation known, wherever its record and the commitment came
    from (the ledger, a document, a pin): a committed key rotates only to what it committed to."""
    for r in rots:
        if r.old in commits:
            _fulfils(r, commits[r.old])


def compromise_reports(rots: list, commits: dict, since: dict) -> tuple:
    """({old key: its rotation} for the reports of a compromise that count, notes on the ones that
    do not) (specs/01 §7.5). A report counts when the rotation fulfils a commitment that was
    stated at or before the last record it vouches for, or that the verifier pinned: a commitment
    made among the records the report disowns may be the thief's own."""
    honoured, notes = {}, []
    for r in rots:
        if r.vouched is None:
            continue
        if r.old not in commits:
            notes.append(f"the rotation at seq {r.seq} reports its old key as compromised, but that key was under "
                         "no commitment: the report proves nothing about who wrote it (specs/01 §7.3)")
        elif since.get(r.old, r.seq) > r.vouched:
            notes.append(f"the rotation at seq {r.seq} reports its old key as compromised and vouches for the "
                         f"records through seq {r.vouched}, but the commitment it fulfils was made after that "
                         f"(seq {since.get(r.old, r.seq)}), by whoever held the key then: the report proves "
                         "nothing about who wrote it (specs/01 §7.5)")
        else:
            honoured[r.old] = r
    return honoured, notes


def key_state(pinned: str, records, strict: bool = False) -> tuple:
    """(keys, rotations, index of the pinned key, commitments, where each was stated) from the
    records given with a piece of evidence: `key_rotated` and `key_committed` records and what a
    key document states (load_rotations). Every rotation must fulfil the commitment its old key
    is under. With `strict`, anything else among the records is an error."""
    found = []
    for rec in records or []:
        action = rec.get("action") if isinstance(rec, dict) else None
        if action == KEY_ROTATED:
            found.append(rotation_of(rec))
        elif strict and action not in (KEY_COMMITTED, COMMITMENT_STATED):
            raise VerifyError("not a key_rotated or key_committed record")
    keys, rots, at = key_history(pinned, found)
    commits, since = key_commitments(keys, rots, records)
    check_commitments(rots, commits)
    return keys, rots, at, commits, since


def rotation_of(rec: dict) -> Rotation:
    """Read one `key_rotated` record on its own: its hash must be the hash of its body and its
    signature must verify with the OLD key it names. That makes the record self-contained
    evidence: whoever trusts the old key can follow it to the new one."""
    if not isinstance(rec, dict) or rec.get("action") != KEY_ROTATED:
        raise VerifyError("not a key_rotated record")
    seq = rec.get("seq")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
        raise VerifyError("rotation record without seq")
    old, new = rec.get("old_pubkey"), rec.get("new_pubkey")
    if not (_is_key_hex(old) and _is_key_hex(new)):
        raise VerifyError(f"rotation record at seq {seq} names no old_pubkey / new_pubkey")
    old, new = old.lower(), new.lower()
    if old == new:
        raise VerifyError(f"rotation record at seq {seq} rotates a key to itself")
    h, sig = rec.get("hash"), rec.get("sig")
    if not isinstance(h, str) or not isinstance(sig, str):
        raise VerifyError(f"rotation record at seq {seq} without hash or sig")
    if record_hash(rec) != h.lower():
        raise VerifyError(f"rotation record at seq {seq}: hash mismatch")
    if not ed25519_ok(old, h.encode("ascii"), sig):
        raise VerifyError(f"rotation record at seq {seq} is not signed with the old key it names")
    # OAA 1.3 (specs/01 §7.4, §7.5): the new key's own signature, the commitment to the key after
    # it, and what the operator vouches for after a compromise
    commits, poss, possessed, vouched = rec.get("next_pubkey_sha256"), rec.get("possession"), False, None
    if commits is not None and not _is_key_hex(commits):
        raise VerifyError(f"rotation record at seq {seq}: next_pubkey_sha256 is not a hash")
    if poss is not None:
        if not isinstance(poss, str) or not ed25519_ok(new, possession_message(rec), poss):
            raise VerifyError(f"rotation record at seq {seq}: the new key did not sign for itself "
                              "(possession invalid)")
        possessed = True
    if rec.get("compromised") is True:
        vouched = rec.get("vouched_through_seq")
        if isinstance(vouched, bool) or not isinstance(vouched, int) or not -1 <= vouched < seq:
            raise VerifyError(f"rotation record at seq {seq} reports a compromise without a "
                              "vouched_through_seq before it")
    elif "compromised" in rec or "vouched_through_seq" in rec:
        raise VerifyError(f"rotation record at seq {seq}: compromised is `true` with a vouched_through_seq, "
                          "or both are absent")
    ts = rec.get("ts")
    return Rotation(seq, old, new, commits.lower() if commits else None, possessed, vouched,
                    ts if isinstance(ts, int) and not isinstance(ts, bool) else None)


def key_history(pinned: str, rotations) -> tuple:
    """(keys, rotations in order, index of the pinned key). `keys[i]` signs the records up to and
    including rotation i, `keys[i + 1]` the ones after. Each rotation must start from the key the
    one before it ended on, no key may come back, and the pinned key must be one of them."""
    pinned = pinned.lower()
    rots = sorted(set(rotations), key=lambda r: r.seq)
    for a, b in zip(rots, rots[1:]):
        if a.seq == b.seq:
            raise VerifyError(f"two different rotation records claim seq {a.seq}")
    keys = [rots[0].old] if rots else [pinned]
    for r in rots:
        if keys[-1] != r.old:
            raise VerifyError(f"rotation at seq {r.seq} does not start from the key in use before it")
        if r.new in keys:
            raise VerifyError(f"rotation at seq {r.seq} returns to a key that was used before")
        keys.append(r.new)
    for a, b in zip(rots, rots[1:]):          # specs/01 §7.4: a rotation that commits binds the next one
        if a.commits is not None:
            _fulfils(b, a.commits)
    if pinned not in keys:
        raise VerifyError("the pinned key is not in this ledger's key history")
    return keys, rots, keys.index(pinned)


def load_rotations(text: str, instance_id: str | None = None) -> list:
    """Rotation records from a file: the document of `GET /v1/instance-keys` (or the operator's
    published one), a JSON array, or one record per line. From a document also its `key_committed`
    records and the commitment it states for its current key (specs/01 §7.4): give the document
    you pin from, because that commitment is taken on its word."""
    try:
        doc = loads_strict(text)
    except ValueError:
        doc = None
    if isinstance(doc, dict) and isinstance(doc.get("instances"), dict):
        doc = _instance_doc(doc, instance_id)
    if isinstance(doc, dict) and "rotations" in doc:
        out = list(doc["rotations"] or []) + list(doc.get("commitments") or [])
        if doc.get("next_pubkey_sha256") is not None:
            out.append({"action": COMMITMENT_STATED, "pubkey": doc.get("current"),
                        "next_pubkey_sha256": doc["next_pubkey_sha256"]})
        return out
    if isinstance(doc, list):
        return doc
    if isinstance(doc, dict):
        return [doc]
    return [loads_strict(ln) for ln in text.splitlines() if ln.strip()]


def _instance_doc(doc, instance_id: str | None) -> dict:
    """The §7.1 document for one instance, from a plain document or {"instances": {id: document}}."""
    if isinstance(doc, dict) and isinstance(doc.get("instances"), dict):
        inst = doc["instances"]
        if instance_id is None:
            if len(inst) != 1:
                raise VerifyError("the document lists several instances: name one (--instance), or give "
                                  "that instance's own document")
            return next(iter(inst.values()))
        if instance_id not in inst:
            raise VerifyError(f"the operator does not list instance {instance_id!r}")
        return inst[instance_id]
    if not isinstance(doc, dict) or "current" not in doc:
        raise VerifyError("not an instance keys document (specs/01 §7.1)")
    return doc


def _doc_current(doc: dict) -> tuple:
    """(current key, key history) of one §7.1 document: its rotations must chain to its `current`."""
    rots = [rotation_of(r) for r in (doc.get("rotations") or [])]
    current = str(doc.get("current") or "").lower()
    if not _is_key_hex(current):
        raise VerifyError("the document names no current key")
    keys, _, _ = key_history(min(rots, key=lambda r: r.seq).old if rots else current, rots)
    if keys[-1] != current:
        raise VerifyError("the document's current key is not where its rotation records lead")
    return current, keys


def check_operator_keys(operator_text: str, gateway_text: str, instance_id: str | None = None) -> dict:
    """specs/01 §1: pin from the operator's published document (`/.well-known/oaa-instance-keys.json`),
    and check the gateway's `GET /v1/instance-keys` against it. The gateway's current key must be the
    operator's, or follow from it by rotations the gateway serves (then the operator's document is
    behind, which §1 does not allow: it must publish every rotation)."""
    op_current, op_keys = _doc_current(_instance_doc(loads_strict(operator_text), instance_id))
    op_doc = _instance_doc(loads_strict(operator_text), instance_id)
    nxt = str(op_doc.get("next") or "").lower()
    if nxt and (not _is_key_hex(nxt) or nxt in op_keys):
        raise VerifyError("the operator's next key is not a new key")
    gw = _instance_doc(loads_strict(gateway_text), None)
    gw_current, gw_keys = _doc_current(gw)
    # OAA 1.3 (specs/01 §7.4): the commitment the current key is under, as each side states it
    op_c, gw_c = op_doc.get("next_pubkey_sha256"), gw.get("next_pubkey_sha256")
    for who, c in (("operator", op_c), ("gateway", gw_c)):
        if c is not None and not _is_key_hex(c):
            raise VerifyError(f"the {who}'s next_pubkey_sha256 is not a hash")
    if nxt and op_c and key_commitment(nxt) != op_c.lower():
        raise VerifyError("the operator's next key is not the one its document commits to")
    if gw_current == op_current:
        if op_c and gw_c and op_c.lower() != gw_c.lower():
            raise VerifyError("operator and gateway state different commitments for the current key")
        return {"pinned": op_current, "current": gw_current, "status": "agrees", "next": nxt or None,
                "commitment": (op_c or gw_c or "").lower() or None}
    if op_current in gw_keys and gw_keys.index(op_current) < gw_keys.index(gw_current):
        return {"pinned": op_current, "current": gw_current, "status": "operator document behind",
                "rotations": gw_keys.index(gw_current) - gw_keys.index(op_current)}
    raise VerifyError("the gateway's current key does not follow from the key the operator publishes")


def verify_ledger(lines, pubkey_hex: str | None = None, allow_gaps: bool = False,
                  tenant: str | None = None, rotations=None) -> LedgerReport:
    """Replay a ledger (specs/01 §5). `lines` is an iterable of JSON lines.

    Full mode: seq runs 0,1,2,… and every `prev` is the previous `hash`.
    Slice mode (`allow_gaps`): seq strictly increases and `prev` is checked
    only between adjacent seqs. Every record's hash, and its signature when a
    public key is given, is checked in both modes.

    Tenant chains (§5.3) are replayed as well: in full mode every tenant's chain must start at
    `tseq` 0 and run without a gap; in slice mode `tprev` is checked between adjacent `tseq`s.
    With `tenant`, the file is meant to be everything the ledger holds for that tenant from its
    first chained record on: every record must be that tenant's, `tseq` must run without a gap
    and every `tprev` must link. `tenant_range` then says which part of the chain the file covers.

    Key rotation (§7): `pubkey_hex` is the key the verifier pinned, at whatever time. Rotation
    records are taken from the file and from `rotations` (records, for a slice that does not hold
    them), and each record is checked against the key in force at its `seq`. Later keys are
    authorised by the rotation records; earlier ones are covered by the hash chain, so records
    older than the pinned key are accepted only where the file is contiguous (a full ledger, a
    tenant's complete slice) and holds a record signed with the pinned key or a later one.

    Retention (specs/12): a full ledger whose first record has `seq > 0` verifies only as what is
    left after a recorded deletion (§5.1); a tenant's slice that starts at `tseq > 0` is complete
    since a deletion when it holds that tenant's `tenant_pruned` record for it (§5.2). The rotation
    records of a deleted part come from `rotations` (the gateway keeps serving them, §6).
    """
    contiguous = not allow_gaps or tenant is not None
    full = not allow_gaps and tenant is None
    allow_gaps = allow_gaps or tenant is not None
    lines = list(lines)
    # specs/12 §5.1 step 1: a full ledger that starts after seq 0 is what a recorded deletion left
    start = 0
    if full:
        first = next((ln for ln in lines if ln.strip()), None)
        try:
            fs = loads_strict(first).get("seq") if first is not None else None
        except (ValueError, AttributeError):
            fs = None
        if isinstance(fs, int) and not isinstance(fs, bool) and fs > 0:
            stated = False
            for ln in lines:
                if LEDGER_PRUNED in ln:
                    try:
                        r = loads_strict(ln)
                    except ValueError:
                        continue
                    if isinstance(r, dict) and r.get("action") == LEDGER_PRUNED and r.get("through_seq") == fs - 1:
                        stated = True
            if not stated:
                return LedgerReport(False, 0, error=f"the file starts at seq {fs} and no ledger_pruned record "
                                                    f"states a deletion through {fs - 1}: more was removed than "
                                                    "was recorded")
            start = fs
    keys, rots, pinned_at = [], [], 0
    commits: dict = {}         # key -> the hash of its successor it is committed to (specs/01 §7.4)
    since: dict = {}           # key -> the seq at which that commitment was stated (-1: pinned)
    if pubkey_hex is not None:
        candidates = list(rotations or [])
        for line in lines:
            if KEY_ROTATED in line:
                try:
                    candidates.append(loads_strict(line))
                except ValueError:
                    pass                      # reported by the main pass
        try:
            # commitments (specs/01 §7.4): a key is under the one its rotation record states and
            # under the `key_committed` records it signed, given here or found in the file; every
            # rotation known, in the file or given with it, must fulfil the one its old key is under
            keys, rots, pinned_at, commits, since = key_state(pubkey_hex, candidates)
        except VerifyError as e:
            return LedgerReport(False, 0, error=f"key rotation: {e}")
    earlier_seen = anchored = False
    last: tuple[int, str] | None = None
    count = 0
    chains: dict = {}          # tenant -> (tseq, hash, seq, ts) of its last chained record seen
    first_tseq: dict = {}      # tenant -> first tseq seen
    firsts: dict = {}          # tenant -> its first chained record (specs/12 §5)
    prunes: list = []          # ledger_pruned records, in seq order
    tprunes: dict = {}         # (tenant, through_tseq) -> tenant_pruned record
    lacking: list = []         # seqs of chained records without tprev_seq/tprev_ts (specs/12 §3.1)
    no_prev_ts: list = []      # seqs of records without prev_ts (specs/01 §2, specs/12 §3)
    first_prev_ts = None       # seq of the first record in the file that carries prev_ts
    last_ts = None             # the previous record's ts, for prev_ts (specs/01 §5.1 step 6)
    restores: list = []        # ledger_restored records (specs/01 §3.1)
    first_rec = None

    def fail(msg: str) -> LedgerReport:
        return LedgerReport(False, count, head_seq=count - 1 if count else None, error=msg)

    for lineno, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            rec = loads_strict(line)
        except json.JSONDecodeError:
            return fail(f"line {lineno} is not JSON")
        if not isinstance(rec, dict):
            return fail(f"line {lineno} is not a JSON object")
        h = rec.get("hash")
        if not isinstance(h, str):
            return fail(f"line {lineno}: missing `hash`")
        seq = rec.get("seq")
        if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
            return fail(f"line {lineno} has no numeric `seq`")
        expected_next = last[0] + 1 if last else start
        if not allow_gaps and seq != expected_next:
            return fail(f"seq {seq} != expected {expected_next}")
        if allow_gaps and last and seq <= last[0]:
            return fail(f"seq {seq} is not greater than the previous seq {last[0]}")
        if last and seq == last[0] + 1:
            want_prev = last[1]
        elif last is None and seq == 0:
            want_prev = GENESIS_PREV
        elif last is None and start:
            want_prev = None  # after a deletion: checked against ledger_pruned below (specs/12 §5.1)
        else:
            want_prev = None  # across a gap in a slice: nothing to link against
        if want_prev is not None and rec.get("prev") != want_prev:
            return fail(f"prev does not chain at seq {seq}")
        if record_hash(rec) != h.lower():
            return fail(f"hash mismatch at seq {seq} (tampered)")
        if pubkey_hex is not None:
            sig = rec.get("sig")
            epoch = sum(1 for r in rots if r.seq < seq)       # the key in force at this seq
            if not isinstance(sig, str) or not ed25519_ok(keys[epoch], h.encode("ascii"), sig):
                hint = (" (if the gateway rotated its key, give its rotation records)"
                        if not rots and (allow_gaps or start) else "")
                return fail(f"signature invalid/absent at seq {seq}{hint}")
            if epoch < pinned_at:
                if not contiguous:
                    return fail(f"seq {seq} was signed before the pinned key came into use: verify the "
                                "full ledger, or pin the earlier key")
                earlier_seen = True
            else:
                anchored = True
        # time (specs/01 §5.1 step 6): every record from the first that carries prev_ts on states
        # when the one before it was written, and its own ts is not earlier
        ts = rec.get("ts")
        if "prev_ts" in rec:
            pts = rec["prev_ts"]
            if seq == 0:
                if pts is not None:
                    return fail(f"seq 0: prev_ts is not null")
            elif not _int(pts) or pts < 0:
                return fail(f"seq {seq}: `prev_ts` is not a number")
            if not _int(ts):
                return fail(f"seq {seq}: a record with prev_ts has no numeric `ts`")
            if pts is not None and pts > ts:
                return fail(f"ts steps back at seq {seq}: the record before it was written at {pts}, "
                            f"this one says {ts}")
            if last is not None and seq == last[0] + 1 and pts != last_ts:
                return fail(f"seq {seq}: prev_ts does not name the ts of seq {seq - 1}")
            if first_prev_ts is None:
                first_prev_ts = seq
        else:
            if first_prev_ts is not None:
                return fail(f"seq {seq} lacks prev_ts after records that carry it")
            no_prev_ts.append(seq)
        action = rec.get("action")
        if action in (LEDGER_PRUNED, LEDGER_RESTORED, KEY_COMMITTED) and rec.get("tenant") is not None:
            return fail(f"seq {seq}: a {action} record names a tenant")
        if pubkey_hex is not None and action == KEY_COMMITTED:
            # specs/01 §7.4: one commitment per key; the first one stands
            ckey, chash = rec.get("pubkey"), rec.get("next_pubkey_sha256")
            if not _is_key_hex(ckey) or ckey.lower() != keys[epoch]:
                return fail(f"seq {seq}: the key_committed record does not name the key that signs it")
            if not _is_key_hex(chash):
                return fail(f"seq {seq}: the key_committed record's next_pubkey_sha256 is not a hash")
            if commits.setdefault(keys[epoch], chash.lower()) != chash.lower():
                return fail(f"seq {seq}: a second, different commitment under one key (the first one stands)")
            since[keys[epoch]] = min(since.get(keys[epoch], seq), seq)
        if pubkey_hex is not None and action == LEDGER_PRUNED and rec.get("next_pubkey_sha256") is not None:
            # specs/01 §7.4: a deletion carries the commitment in force past the record that made it
            chash = rec["next_pubkey_sha256"]
            if not _is_key_hex(chash):
                return fail(f"seq {seq}: the ledger_pruned record's next_pubkey_sha256 is not a hash")
            if commits.setdefault(keys[epoch], chash.lower()) != chash.lower():
                return fail(f"seq {seq}: the deletion states another commitment than the one the key is under")
            since.setdefault(keys[epoch], seq)
        if pubkey_hex is not None and action == KEY_ROTATED and keys[epoch] in commits:
            try:
                _fulfils(next(r for r in rots if r.seq == seq), commits[keys[epoch]])
            except VerifyError as e:
                return fail(str(e))
        if action == LEDGER_RESTORED:
            rt, lt = rec.get("restored_through_seq"), rec.get("lost_through_seq")
            if not _int(rt) or rt != seq - 1:
                return fail(f"seq {seq}: the ledger_restored record does not name the record before it as "
                            "restored_through_seq")
            if lt is not None and (not _int(lt) or lt < rt):
                return fail(f"seq {seq}: the ledger_restored record's lost_through_seq is before the restored part")
            lh = rec.get("lost_through_hash")
            if lh is not None and not (isinstance(lh, str) and len(lh) == 64):
                return fail(f"seq {seq}: the ledger_restored record's lost_through_hash is not a hash")
            restores.append(rec)
        # the tenant's own chain
        t = rec.get("tenant")
        if tenant is not None and t != tenant:
            return fail(f"seq {seq} is not a record of tenant {tenant}")
        if isinstance(t, str):
            tseq, tprev = rec.get("tseq"), rec.get("tprev")
            if tseq is not None and (isinstance(tseq, bool) or not isinstance(tseq, int) or tseq < 0):
                return fail(f"seq {seq}: `tseq` is not a number")
            known = chains.get(t)
            if tseq is not None and known is not None:
                if tseq == known[0] + 1:
                    if tprev != known[1]:
                        return fail(f"tprev does not chain at tseq {tseq} of tenant {t} (seq {seq})")
                elif tseq <= known[0]:
                    return fail(f"tseq {tseq} of tenant {t} is not greater than the previous tseq {known[0]}")
                elif not allow_gaps or tenant is not None:
                    return fail(f"tenant {t}: tseq {known[0] + 1} to {tseq - 1} missing before seq {seq} "
                                f"(a record was left out)")
            elif tseq is not None:
                if tseq == 0:
                    if tprev != GENESIS_PREV:
                        return fail(f"tprev of tenant {t}'s first record is not the genesis value (seq {seq})")
                elif not allow_gaps and not start:
                    return fail(f"tenant {t}: chain starts at tseq {tseq}, the records before it are missing "
                                f"(seq {seq})")
                first_tseq[t] = tseq
                firsts[t] = rec
            elif known is not None:
                return fail(f"seq {seq}: a record of tenant {t} without tseq after its chain began")
            # where and when the tenant's previous record was (specs/01 §2): checked wherever that
            # record is in the file. Records written before the fields existed carry neither.
            if tseq is not None and ("tprev_seq" in rec or "tprev_ts" in rec):
                pseq, pts = rec.get("tprev_seq"), rec.get("tprev_ts")
                for name, v in (("tprev_seq", pseq), ("tprev_ts", pts)):
                    if v is not None and (isinstance(v, bool) or not isinstance(v, int) or v < 0):
                        return fail(f"seq {seq}: `{name}` is not a number")
                if tseq == 0:
                    if pseq is not None or pts is not None:
                        return fail(f"seq {seq}: tenant {t}'s first record names a previous record "
                                    "(tprev_seq/tprev_ts)")
                elif pseq is None or pts is None or pseq >= seq:
                    return fail(f"seq {seq}: tprev_seq/tprev_ts do not name an earlier record of tenant {t}")
                elif _int(rec.get("ts")) and pts > rec["ts"]:
                    return fail(f"seq {seq}: tprev_ts is later than the record's own ts (tenant {t})")
                elif known is not None and tseq == known[0] + 1 and (pseq, pts) != (known[2], known[3]):
                    return fail(f"tprev_seq/tprev_ts do not match the previous record of tenant {t} "
                                f"(seq {seq})")
            if tseq is not None:
                chains[t] = (tseq, h.lower(), seq, rec.get("ts"))
            if rec.get("action") == TENANT_PRUNED and tseq is not None:
                tprunes[(t, rec.get("through_tseq"))] = rec
            if tseq is not None and "tprev_ts" not in rec:
                lacking.append(seq)
        if rec.get("action") == LEDGER_PRUNED:
            prunes.append(rec)
        if first_rec is None:
            first_rec = rec
        last = (seq, h.lower())
        last_ts = ts
        count += 1
    if last is None:
        return LedgerReport(False, 0, error="the ledger holds no records")
    if earlier_seen and not anchored:
        return LedgerReport(False, count, head_seq=last[0], keys=keys,
                            error="no record in this file is signed with the pinned key or a later one: "
                                  "nothing ties the earlier records to it")
    try:                           # commitments learned in the file bind rotations given with it too
        check_commitments(rots, commits)
    except VerifyError as e:
        return LedgerReport(False, count, head_seq=last[0], keys=keys, error=f"key rotation: {e}")
    tenant_range = None
    pruned = None
    not_vouched: list = []
    honoured, notes = compromise_reports(rots, commits, since)   # specs/01 §7.5
    for r in honoured.values():
        if r.vouched + 1 < r.seq:
            not_vouched.append((r.vouched + 1, r.seq - 1, r.seq))
        notes.append(f"the key in use until seq {r.seq} was reported compromised: the operator vouches for the "
                     f"records through seq {r.vouched}"
                     + (f"; seq {r.vouched + 1} to {r.seq - 1} are not vouched for" if r.vouched + 1 < r.seq else ""))
    if commits and keys and keys[-1] not in commits:
        notes.append("the key in use at the head is under no commitment to its successor (specs/01 §7.4)")
    for r in restores:
        when = time.strftime("%Y-%m-%d", time.gmtime(r["ts"])) if _int(r.get("ts")) else "?"
        lost = (f"seq {r['restored_through_seq'] + 1} to {r['lost_through_seq']}" if _int(r.get("lost_through_seq"))
                else "an unknown number of records")
        notes.append(f"the ledger was restored from a backup (seq {r['seq']}, {when}): {lost} written before the "
                     f"restore were lost; receipts that pinned them are judged by specs/01 §5.4")
    if tenant is not None:
        if tenant not in chains:
            return LedgerReport(False, count, head_seq=last[0], keys=keys,
                                error=f"no record in this file is on tenant {tenant}'s chain (no tseq): "
                                      "completeness cannot be established")
        tenant_range = (first_tseq[tenant], chains[tenant][0])
        # specs/12 §5.2: a slice that starts later is complete since a deletion that it records
        j = first_tseq[tenant]
        q = tprunes.get((tenant, j - 1)) if j > 0 else None
        if q is not None:
            err = _tenant_start(firsts[tenant], q, tenant, notes, tenant_mode=True)
            if err:
                return LedgerReport(False, count, head_seq=last[0], keys=keys, error=err)
            pruned = (q["ts"], q["retention_days"])
    elif full:
        err, pruned = _retained_ledger(first_rec, start, prunes, firsts, tprunes, lacking, notes,
                                       no_prev_ts, first_prev_ts)
        if err:
            return LedgerReport(False, count, head_seq=last[0], keys=keys, first_seq=start, error=err)
    return LedgerReport(True, count, head_seq=last[0], head_hash=last[1].lower(), tenant_range=tenant_range,
                        keys=keys, first_seq=first_rec["seq"], pruned=pruned, notes=notes,
                        commitment=commits.get(keys[-1]) if keys else None, not_vouched=not_vouched,
                        compromised=[(k, r.seq, r.vouched) for k, r in honoured.items()])


def _int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


OLDER_PART_NOTE = ("tenant {t}: its first record was written before tprev_seq/tprev_ts existed; that the "
                   "records deleted before it were older than the period rests on the gateway's check "
                   "(specs/12 §3.1)")


def _tenant_start(r: dict, q: dict | None, t: str, notes: list, older_part_end: int | None = None,
                  tenant_mode: bool = False) -> str | None:
    """specs/12 §5.1 step 4 for one tenant's first record `r` (tseq > 0) and its `tenant_pruned` `q`."""
    j = r["tseq"]
    if q is None:
        return f"tenant {t}: chain starts at tseq {j} and no tenant_pruned record states a deletion through {j - 1}"
    if not all(_int(q.get(k)) for k in ("through_seq", "retention_days", "ts")):
        return f"tenant {t}: its tenant_pruned record is malformed"
    if "tprev_seq" not in r and "tprev_ts" not in r:
        # §3.1: a record without the fields was signed before they existed and cannot gain them, so
        # the age check of what was deleted before it falls to the gateway, which says so.
        in_older = q.get("older_part") is True and (tenant_mode or (older_part_end is not None
                                                                     and r["seq"] < older_part_end))
        if not in_older:
            return (f"tenant {t}: its first record (tseq {j}) lacks tprev_seq/tprev_ts: completeness cannot be "
                    "established")
        notes.append(OLDER_PART_NOTE.format(t=t))
        return None
    if not _int(r.get("tprev_seq")) or not _int(r.get("tprev_ts")):
        return f"tenant {t}: its first record (tseq {j}) has malformed tprev_seq/tprev_ts"
    if r["tprev_seq"] > q["through_seq"]:
        return (f"tenant {t}: the record before tseq {j} sat at seq {r['tprev_seq']}, after the deletion's cut "
                f"({q['through_seq']}): a record that should remain is missing")
    if q["ts"] - r["tprev_ts"] < q["retention_days"] * DAY:
        return (f"tenant {t}: the record before tseq {j} was younger than the period of {q['retention_days']} "
                "days when it was deleted")
    return None


def _retained_ledger(first: dict, start: int, prunes: list, firsts: dict, tprunes: dict, lacking: list,
                     notes: list, no_prev_ts: list = (), first_prev_ts: int | None = None) -> tuple:
    """specs/12 §5.1 for a full ledger, once the main pass has checked hashes, signatures and links.
    Returns (error or None, (ts, retention_days) of the deletion the file starts after, or None)."""
    if any(not _int(r.get("through_seq")) for r in prunes):
        return "a ledger_pruned record has no through_seq", None
    # a deletion recorded but not carried out yet (the gateway stopped in between, §4)
    for r in prunes:
        if r["through_seq"] >= start:
            notes.append(f"a deletion through seq {r['through_seq']} is recorded (seq {r['seq']}) but not yet "
                         "carried out")
    if not start:
        return None, None
    p = [r for r in prunes if r["through_seq"] == start - 1][-1]
    # steps 2 and 3
    if first.get("prev") != p.get("through_hash") or first.get("ts") != p.get("cut_ts"):
        return "the first record is not the record the deletion names as its cut", None
    if not _int(p.get("retention_days")) or not _int(p.get("ts")) or p["ts"] - p["cut_ts"] < p["retention_days"] * DAY:
        return "the record at the cut was younger than the period when the deletion was recorded", None
    # step 6: the older part (§3.1), as the deletions that reached into it name it
    b = None
    ends = {r["older_part_end"] for r in prunes if "older_part_end" in r}
    if ends:
        if len(ends) > 1 or not all(_int(e) for e in ends):
            return "the ledger_pruned records name different ends of the older part", None
        b = ends.pop()
        spent = False
        for r in prunes:
            named = "older_part_end" in r
            if named and (spent or b >= r["seq"]):
                return (f"ledger_pruned at seq {r['seq']} names an older part after it was spent, or one that "
                        "ends after the record itself"), None
            if not named and r["through_seq"] < b:
                return f"ledger_pruned at seq {r['seq']} removed records of the older part and does not say so", None
            spent = spent or not named
        late = [q for q in lacking if q >= b]
        if late:
            return f"seq {late[0]} lies after the older part and lacks tprev_seq/tprev_ts", None
        late = [q for q in no_prev_ts if q >= b]
        if late:
            return f"seq {late[0]} lies after the older part and lacks prev_ts", None
        # the older part still in the file shows where it ends: the first record with prev_ts
        if "prev_ts" not in first and first_prev_ts is not None and first_prev_ts != b:
            return (f"the ledger_pruned records name seq {b} as the end of the older part, but the first record "
                    f"with prev_ts is seq {first_prev_ts}"), None
    # step 4: every tenant's first record
    for t, r in firsts.items():
        if r["tseq"] == 0:
            continue
        q = tprunes.get((t, r["tseq"] - 1))
        if q is not None and _int(q.get("through_seq")) and q["through_seq"] > p["through_seq"]:
            return f"tenant {t}: its tenant_pruned record reaches past the ledger's deletion", None
        err = _tenant_start(r, q, t, notes, older_part_end=b)
        if err:
            return err, None
    return None, (p["ts"], p["retention_days"])


# -------------------------------------------------------------- receipts
CALLER_IDS = ("attested", "token", "asserted")
CALLER_KEYS = ("pinned", "resolver")


def _hex64(v) -> bool:
    return isinstance(v, str) and len(v) == 64 and all(c in "0123456789abcdef" for c in v)


def check_receipt_12(facts: dict, policy=None, sent: bytes | None = None) -> None:
    """The OAA 1.2 fields of a receipt (specs/03 §2 step 6), where present. `policy`: the policy
    document the holder has, checked against `policy_hash`; `sent`: the bytes sent to the provider,
    checked against `sent_sha256`. From OAA 1.4 (step 7) a refusal may name its policy and,
    for a `pii_block`, its detectors, checked as an answer's; it never names bytes sent."""
    refusal = facts.get("route") == "none"
    if refusal and "sent_sha256" in facts:
        raise VerifyError("sent_sha256 on a refusal: a refused request sends nothing to a provider")
    cid = facts.get("caller_id")
    if cid is not None and cid not in CALLER_IDS:
        raise VerifyError(f"caller_id '{cid}' is not attested, token or asserted")
    if "caller_key" in facts:
        if cid not in ("attested", "token"):
            raise VerifyError("caller_key on a receipt whose caller_id is not attested or token")
        if facts["caller_key"] not in CALLER_KEYS:
            raise VerifyError(f"caller_key '{facts['caller_key']}' is not pinned or resolver")
    elif cid in ("attested", "token"):
        raise VerifyError(f"caller_id {cid} without caller_key")
    for f in ("policy_hash", "sent_sha256"):
        if f in facts and not _hex64(facts[f]):
            raise VerifyError(f"{f} is not 64 lowercase hex characters")
    if "detectors" in facts:
        d = facts["detectors"]
        if not isinstance(d, list) or not all(isinstance(x, dict) and isinstance(x.get("name"), str) for x in d):
            raise VerifyError("detectors is not an array of objects with a name")
    if policy is not None:
        if "policy_hash" not in facts:
            raise VerifyError("the receipt names no policy_hash to check the policy against"
                              + (" (a refusal names it from OAA 1.4 on, and only when a policy governed the caller)" if refusal else ""))
        if facts["policy_hash"] != canonical_sha256(policy):
            raise VerifyError("the receipt's policy_hash is not of this policy document")
    if sent is not None:
        if "sent_sha256" not in facts:
            raise VerifyError("the receipt names no sent_sha256 to check the sent bytes against")
        if facts["sent_sha256"] != hashlib.sha256(sent).hexdigest():
            raise VerifyError("the receipt's sent_sha256 is not of these bytes")


def verify_receipt(receipt: str, pubkey_hex: str, request=None, policy=None, sent: bytes | None = None) -> dict:
    """Verify a receipt (`OAA-Receipt`, earlier `X-Malgra-Receipt`; specs/03); return its facts. With `policy` (the policy document)
    and `sent` (the bytes sent to the provider) also the OAA 1.2 hashes that name them."""
    parts = receipt.strip().split(".")
    if len(parts) != 3:
        raise VerifyError("receipt is not <version>.<body>.<sig>")
    ver, b64, sig = parts
    if ver != RECEIPT_PREFIX:
        raise VerifyError(f"unknown receipt version '{ver}'")
    try:
        canon = b64url_decode(b64)
    except ValueError as e:
        raise VerifyError(f"receipt body is not base64url: {e}") from None
    if not ed25519_ok(pubkey_hex, canon, sig):
        raise VerifyError("receipt signature invalid")
    facts = loads_strict(canon.decode("utf-8"))
    if not isinstance(facts, dict) or canonical(facts).encode("utf-8") != canon:
        raise VerifyError("receipt body is not canonical JSON")
    if "route" not in facts or "policy" not in facts:
        raise VerifyError("not a receipt: the signed body has no route and policy")
    if request is not None and facts.get("request_sha256") != canonical_sha256(request):
        raise VerifyError("the receipt is not for this request (request_sha256)")
    check_receipt_12(facts, policy, sent)
    return facts


@dataclass
class AuditReport:
    ok: bool
    checked: int = 0            # receipts whose pinned head matches the ledger
    skipped: int = 0            # receipts without ledger_seq / ledger_hash
    not_checkable: int = 0      # slice mode: the pinned head record is not in the slice
    tenant_checked: int = 0     # receipts whose pinned tenant head matches the tenant's chain
    before_retained: int = 0    # receipts that pin a head a recorded deletion removed (specs/12 §5.3)
    lost_in_restore: int = 0    # receipts that pinned a record a recorded restore lost (specs/01 §5.4)
    records_checked: int = 0    # receipts whose `records` count the ledger backs (specs/14 §1)
    tenant_range: tuple | None = None
    problems: list = field(default_factory=list)
    notes: list = field(default_factory=list)


def _receipt_key(receipt: str, keys: list, rots: list) -> str:
    """The key a receipt must verify with: the one in force after the head record it pins (a
    rotation happens while the gateway is stopped, so a receipt that pins the rotation record
    itself was already issued under the new key). Without a pinned head: whichever verifies."""
    if len(keys) <= 1:
        return keys[0]
    try:
        seq = json.loads(b64url_decode(receipt.strip().split(".")[1])).get("ledger_seq")
    except (ValueError, IndexError, AttributeError):
        seq = None
    if isinstance(seq, int) and not isinstance(seq, bool):
        return keys[sum(1 for r in rots if r.seq <= seq)]
    for k in keys:
        try:
            verify_receipt(receipt, k)
            return k
        except VerifyError:
            continue
    return keys[-1]


def audit_receipts(lines, receipts, pubkey_hex: str, allow_gaps: bool = False,
                   tenant: str | None = None, rotations=None) -> AuditReport:
    """Check a ledger against receipts that pin its head (specs/03 §4).

    The ledger is verified first (specs/01 §5). Then each receipt, verified with the same key,
    must find the record at its `ledger_seq` with exactly its `ledger_hash`, and, when it pins a
    tenant head (`tenant_seq`, `tenant_hash`), the record of that tenant at that `tseq` with
    exactly that hash. With `tenant`, the file is that tenant's complete slice (§5.3): it must
    reach every tenant head a receipt pins.

    After a recorded deletion (specs/12 §5.3), a receipt that pins a head below the first record
    the file still holds (or below a tenant's first `tseq`) is counted as before the retained
    ledger: its signature is checked, its pinned head cannot be, and it contradicts nothing."""
    lines = [ln for ln in lines if ln.strip()]
    led = verify_ledger(lines, pubkey_hex, allow_gaps, tenant, rotations)
    if not led.ok:
        return AuditReport(False, problems=[f"ledger does not verify: {led.error}"])
    rots = sorted({rotation_of(r) for r in
                   [loads_strict(ln) for ln in lines if KEY_ROTATED in ln] + list(rotations or [])
                   if isinstance(r, dict) and r.get("action") == KEY_ROTATED}, key=lambda r: r.seq)
    by_seq, by_tseq, tenant_top, by_req = {}, {}, {}, {}
    for ln in lines:
        rec = loads_strict(ln)
        by_seq[rec["seq"]] = rec["hash"]
        if isinstance(rec.get("req"), str):
            by_req.setdefault(rec["req"], []).append(rec["seq"])
        if isinstance(rec.get("tenant"), str) and isinstance(rec.get("tseq"), int):
            by_tseq[(rec["tenant"], rec["tseq"])] = rec["hash"]
            tenant_top[rec["tenant"]] = max(tenant_top.get(rec["tenant"], -1), rec["tseq"])
    top = max(by_seq) if by_seq else -1
    low = min(by_seq) if by_seq else 0
    tenant_low: dict = {}
    for (t, ts_) in by_tseq:
        tenant_low[t] = min(tenant_low.get(t, ts_), ts_)
    retained = led.pruned is not None          # what a recorded deletion left (specs/12)
    restores = [r for r in (loads_strict(ln) for ln in lines if LEDGER_RESTORED in ln)
                if isinstance(r, dict) and r.get("action") == LEDGER_RESTORED]
    rep = AuditReport(True, tenant_range=led.tenant_range)
    reported = {k: at for k, at, _ in led.compromised}
    under_reported: dict = {}
    for i, receipt in enumerate(receipts, 1):
        try:
            rkey = _receipt_key(receipt, led.keys or [pubkey_hex], rots)
            facts = verify_receipt(receipt, rkey)
        except VerifyError as e:
            rep.problems.append(f"receipt {i}: {e}")
            continue
        if rkey in reported:
            under_reported[reported[rkey]] = under_reported.get(reported[rkey], 0) + 1
        if _lost_in_restore(facts, restores, by_seq):
            rep.lost_in_restore += 1
            continue
        before = False
        # the tenant's own chain head
        rt, tseq, twant = facts.get("tenant"), facts.get("tenant_seq"), facts.get("tenant_hash")
        if isinstance(rt, str) and isinstance(tseq, int) and isinstance(twant, str) and (tenant is None or rt == tenant):
            tgot = by_tseq.get((rt, tseq))
            if tgot is None:
                if retained and rt in tenant_low and tseq < tenant_low[rt]:
                    before = True
                elif tseq > tenant_top.get(rt, -1):
                    rep.problems.append(f"receipt {i}: tenant {rt}'s records end at tseq {tenant_top.get(rt, -1)}, "
                                        f"before the pinned tenant head tseq {tseq} (cut short)")
                elif not allow_gaps or tenant is not None:
                    rep.problems.append(f"receipt {i}: no record of tenant {rt} with tseq {tseq}")
            elif tgot != twant.lower():
                rep.problems.append(f"receipt {i}: tenant {rt}'s record at tseq {tseq} is not the one the receipt "
                                    f"pinned (changed after the receipt was issued)")
            else:
                rep.tenant_checked += 1
        seq, want = facts.get("ledger_seq"), facts.get("ledger_hash")
        if not isinstance(seq, int) or not isinstance(want, str):
            rep.skipped += 1
            rep.before_retained += before
            continue
        hit = next((x for x in led.not_vouched if x[0] <= seq <= x[1]), None)
        if hit is not None:            # specs/01 §7.5
            rep.problems.append(f"receipt {i}: it pins seq {seq}, which the operator does not vouch for after "
                                f"the compromise reported at seq {hit[2]}")
            continue
        got = by_seq.get(seq)
        if got is None and retained and seq < low:
            rep.before_retained += 1
        elif got is None:
            rep.before_retained += before
            if seq > top:
                rep.problems.append(f"receipt {i}: the ledger ends at seq {top}, before the pinned head "
                                    f"seq {seq} (truncated)")
            elif allow_gaps:
                rep.not_checkable += 1
            else:
                rep.problems.append(f"receipt {i}: no record with seq {seq}")
        elif got != want.lower():
            rep.before_retained += before
            rep.problems.append(f"receipt {i}: the record at seq {seq} is not the one the receipt pinned "
                                f"(the ledger was changed after the receipt was issued)")
        else:
            rep.before_retained += before
            rep.checked += 1
            # specs/14 §1: the receipt counts the request's records up to the head it pins
            n = facts.get("records")
            if "records" in facts and isinstance(facts.get("req"), str) and (
                    (tenant is None and not allow_gaps) or (tenant is not None and facts.get("tenant") == tenant)):
                have = sum(1 for q in by_req.get(facts["req"], ()) if q <= seq)
                if not _count(n):
                    pass                                   # reported by receipt_records_problems
                elif have == n:
                    rep.records_checked += 1
                elif have < n and retained:
                    rep.before_retained += 1               # some of them may have been deleted
                elif have < n:
                    rep.problems.append(f"receipt {i}: the ledger holds {have} record(s) of request "
                                        f"{facts['req']} up to seq {seq}, the receipt counts {n} "
                                        f"(a recorded decision is missing)")
                else:
                    rep.problems.append(f"receipt {i}: the ledger holds {have} record(s) of request "
                                        f"{facts['req']} up to seq {seq}, the receipt counts only {n}")
        rep.problems.extend(f"receipt {i}: {p}" for p in receipt_records_problems(facts))
    for at, n in sorted(under_reported.items()):   # specs/01 §7.5
        rep.notes.append(f"{n} receipt(s) are signed with the key reported compromised at seq {at}. Whoever held "
                         "that key can still sign a receipt that pins a genuine head: such a receipt counts for "
                         "what the ledger's own records of its request confirm, not for what only it says")
    rep.ok = not rep.problems
    return rep


def _count(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def receipt_records_problems(facts: dict, passes: bool | None = None) -> list:
    """What a receipt's own `records` count says without a ledger (specs/14 §1).

    A refusal is always recorded, so `policy: block` with `records: 0` is the gateway's signed word
    that it refused a request without recording it. With `passes` (the caller's governance
    statement says `audit.passes: true`), so is an allowed request with `records: 0`."""
    if "records" not in facts:
        return []
    n = facts["records"]
    if not _count(n):
        return ["`records` is not a non-negative integer"]
    if not isinstance(facts.get("ledger_seq"), int):
        return ["`records` without `ledger_seq`"]
    if n == 0 and facts.get("policy") == "block":
        return ["a refusal with records 0: the gateway signed that it did not record a refusal"]
    if n == 0 and passes and facts.get("policy") == "allow":
        return ["records 0 for a caller whose every allowed request is recorded (audit.passes): "
                "the gateway signed that it did not record this request"]
    return []


def _lost_in_restore(facts: dict, restores: list, by_seq: dict) -> bool:
    """specs/01 §5.4: a receipt issued before a recorded restore that pinned a record the restore
    lost. Only when the ledger now disagrees with it: a receipt that still matches is checked as
    usual."""
    seq, want, ts = facts.get("ledger_seq"), facts.get("ledger_hash"), facts.get("ts")
    if not (_int(seq) and isinstance(want, str) and _int(ts)):
        return False
    if by_seq.get(seq) == want.lower():
        return False
    for r in restores:
        rt, lt, lh = r.get("restored_through_seq"), r.get("lost_through_seq"), r.get("lost_through_hash")
        if not (_int(rt) and _int(r.get("ts"))) or seq <= rt or ts >= r["ts"]:
            continue
        if lt is not None and seq > lt:
            continue
        if lt == seq and isinstance(lh, str) and lh.lower() != want.lower():
            continue
        return True
    return False


# ------------------------------------------------- posture attestations
# ------------------------------------------------------------ witnesses (specs/14, OAA 1.1)
WITNESS_LEEWAY_SECS = 300


def _is_hash_hex(s) -> bool:
    return _is_key_hex(s)


def _checkpoint_shape(cp) -> None:
    if not isinstance(cp, dict) or cp.get("kind") != "checkpoint":
        raise VerifyError("not a checkpoint: kind is not 'checkpoint'")
    if not isinstance(cp.get("log"), str) or not cp["log"]:
        raise VerifyError("checkpoint without log")
    if not _count(cp.get("seq")):
        raise VerifyError("checkpoint without a seq")
    if not _is_hash_hex(cp.get("hash")):
        raise VerifyError("checkpoint without a 64-hex hash")
    if not _count(cp.get("ts")):
        raise VerifyError("checkpoint without ts")


def verify_checkpoint(doc: dict, pubkey_hex: str) -> dict:
    """A gateway's checkpoint (specs/14 §2); returns the signed checkpoint."""
    if not isinstance(doc, dict) or not isinstance(doc.get("checkpoint"), dict):
        raise VerifyError("not a checkpoint document")
    cp = doc["checkpoint"]
    _checkpoint_shape(cp)
    if isinstance(doc.get("pubkey"), str) and doc["pubkey"].lower() != pubkey_hex.lower():
        raise VerifyError("checkpoint signed with another key than the one given")
    if not ed25519_ok(pubkey_hex, canonical(cp).encode("utf-8"), doc.get("sig") or ""):
        raise VerifyError("checkpoint signature invalid")
    return cp


def _keys_at(seq: int, keys: list, rots: list) -> list:
    """The instance keys a checkpoint of the head at `seq` may be signed with: the key that signed
    that record, or the one after it when the record is a rotation (the gateway restarts on the
    new key, as for receipts)."""
    if len(keys) <= 1:
        return list(keys)
    a, b = keys[sum(1 for r in rots if r.seq < seq)], keys[sum(1 for r in rots if r.seq <= seq)]
    return [a] if a == b else [a, b]


def _from_pinned(candidates: list, keys: list, at: int, what: str) -> list:
    """Those of `candidates` that the pinned key leads to. Rotation records lead forward from a
    pinned key, never back (specs/01 §7.2)."""
    ok = [k for k in candidates if k in keys[at:]]
    if not ok:
        raise VerifyError(f"{what} is from before the pinned key came into use: rotation records do not lead "
                          "back to it")
    return ok


def _undated_after_retirement(key: str, rots: list, times) -> "Rotation | None":
    """The rotation that retired `key`, when nothing dates a signature of that key before it: no
    trusted witness's time in `times` is earlier than the rotation record. Whoever kept the old
    private key can make such a signature at any time (specs/01 §7.5, specs/16 §9)."""
    r = next((r for r in rots if r.old == key), None)
    if r is None or (r.ts is not None and any(t < r.ts for t in times)):
        return None
    return r


def verify_cosignature(doc: dict, witnesses: dict, gateway_keys: list | None = None) -> dict:
    """A witness's cosignature of a checkpoint (specs/14 §3, §5 step 2); returns its body.

    `witnesses` maps the names of trusted witnesses to their public keys. `gateway_keys` are the
    instance keys the checkpoint may be signed with; without them only the cosignature's own copy
    of the gateway key is used, which shows the two signatures agree, not whose key it is."""
    if not isinstance(doc, dict) or not isinstance(doc.get("cosignature"), dict):
        raise VerifyError("not a cosignature document")
    body = doc["cosignature"]
    if body.get("kind") != "cosignature":
        raise VerifyError("not a cosignature: kind is not 'cosignature'")
    name = body.get("witness")
    if not isinstance(name, str) or name not in witnesses:
        raise VerifyError(f"cosignature by a witness that is not trusted: {name!r}")
    wkey = witnesses[name].lower()
    if isinstance(doc.get("pubkey"), str) and doc["pubkey"].lower() != wkey:
        raise VerifyError(f"cosignature of {name} made with another key than the trusted one")
    if not _count(body.get("ts")):
        raise VerifyError("cosignature without ts")
    if not ed25519_ok(wkey, canonical(body).encode("utf-8"), doc.get("sig") or ""):
        raise VerifyError(f"cosignature of {name}: signature invalid")
    cp = body.get("checkpoint")
    _checkpoint_shape(cp)
    gpub = body.get("checkpoint_pubkey")
    if not _is_key_hex(gpub):
        raise VerifyError("cosignature without the gateway's key")
    if gateway_keys is not None and gpub.lower() not in [k.lower() for k in gateway_keys]:
        raise VerifyError(f"the checkpoint at seq {cp['seq']} is signed with a key that is not the "
                          f"instance key in force there")
    if not ed25519_ok(gpub, canonical(cp).encode("utf-8"), body.get("checkpoint_sig") or ""):
        raise VerifyError(f"the gateway's signature on the checkpoint at seq {cp['seq']} is invalid")
    return body


def split_views(bodies) -> list:
    """Cosigned checkpoints of one log, one seq and two hashes: the gateway committed to two
    different ledgers (specs/14 §5 step 3). Needs no ledger."""
    seen: dict = {}
    for b in bodies:
        cp = b["checkpoint"]
        seen.setdefault((cp["log"], cp["seq"]), set()).add(cp["hash"].lower())
    return [f"split view: log {log} has {len(h)} different hashes at seq {seq}"
            for (log, seq), h in sorted(seen.items()) if len(h) > 1]


@dataclass
class WitnessReport:
    ok: bool
    checked: int = 0            # cosigned checkpoints the ledger agrees with
    not_checkable: int = 0      # slice or tenant mode: the checkpoint's record is not in the file
    before_retained: int = 0    # the checkpoint's record was deleted under specs/12
    witnesses: list = field(default_factory=list)
    latest: tuple | None = None  # (seq, earliest witness ts) of the highest checkpoint the ledger agrees with
    problems: list = field(default_factory=list)


def _rotations_in(lines, rotations) -> list:
    return sorted({rotation_of(r) for r in
                   [loads_strict(ln) for ln in lines if KEY_ROTATED in ln] + list(rotations or [])
                   if isinstance(r, dict) and r.get("action") == KEY_ROTATED}, key=lambda r: r.seq)


def audit_witnessed(lines, cosignatures, pubkey_hex: str, witnesses: dict, allow_gaps: bool = False,
                    tenant: str | None = None, rotations=None, log: str | None = None) -> WitnessReport:
    """Check a ledger against cosigned checkpoints (specs/14 §5).

    Every cosignature must verify with a trusted witness key and carry a checkpoint the gateway
    signed with the instance key in force at its `seq`. No two may name different hashes for one
    `seq`. The ledger must hold the record at each checkpoint's `seq` with exactly its hash, and
    that record must be no newer than the witness's time plus the leeway. With several logs among
    the cosignatures, `log` says which one this ledger is."""
    lines = [ln for ln in lines if ln.strip()]
    led = verify_ledger(lines, pubkey_hex, allow_gaps, tenant, rotations)
    if not led.ok:
        return WitnessReport(False, problems=[f"ledger does not verify: {led.error}"])
    rots = _rotations_in(lines, rotations)
    keys = led.keys or [pubkey_hex.lower()]
    rep = WitnessReport(True)
    bodies = []
    for i, doc in enumerate(cosignatures, 1):
        try:
            seq = doc["cosignature"]["checkpoint"]["seq"]
            gk = _keys_at(seq, keys, rots) if _count(seq) else None
        except (KeyError, TypeError):
            gk = None
        try:
            bodies.append(verify_cosignature(doc, witnesses, gk))
        except VerifyError as e:
            rep.problems.append(f"cosignature {i}: {e}")
    logs = sorted({b["checkpoint"]["log"] for b in bodies})
    if log is None and len(logs) > 1:
        rep.problems.append(f"cosignatures of {len(logs)} logs ({', '.join(logs)}): say which log this ledger is")
        bodies = []
    elif log is not None:
        bodies = [b for b in bodies if b["checkpoint"]["log"] == log]
    rep.problems.extend(split_views(bodies))
    rep.witnesses = sorted({b["witness"] for b in bodies})
    by_seq = {}
    for ln in lines:
        rec = loads_strict(ln)
        by_seq[rec["seq"]] = rec
    top = max(by_seq) if by_seq else -1
    low = min(by_seq) if by_seq else 0
    full = not allow_gaps and tenant is None
    for b in bodies:
        cp = b["checkpoint"]
        seq, want = cp["seq"], cp["hash"].lower()
        rec = by_seq.get(seq)
        where = f"checkpoint at seq {seq} (witness {b['witness']})"
        if rec is None:
            if led.pruned is not None and seq < low:
                rep.before_retained += 1
            elif full and seq > top:
                rep.problems.append(f"{where}: the ledger ends at seq {top} (cut short after the witness saw it)")
            elif full:
                rep.problems.append(f"{where}: no record with that seq")
            else:
                rep.not_checkable += 1
        elif rec["hash"].lower() != want:
            rep.problems.append(f"{where}: the record there is not the one the witness saw "
                                f"(the ledger was changed afterwards)")
        elif isinstance(rec.get("ts"), int) and rec["ts"] > b["ts"] + WITNESS_LEEWAY_SECS:
            rep.problems.append(f"{where}: the record's ts {rec['ts']} is later than the time the witness "
                                f"already held its hash ({b['ts']})")
        else:
            rep.checked += 1
            if rep.latest is None or seq > rep.latest[0] or (seq == rep.latest[0] and b["ts"] < rep.latest[1]):
                rep.latest = (seq, b["ts"])         # the highest head, at the earliest time a witness held it
    rep.ok = not rep.problems
    return rep


def load_cosignatures(text: str) -> list:
    """Cosignatures from a file: a JSON array, one document, or one document per line."""
    try:
        doc = loads_strict(text)
    except ValueError:
        doc = None
    if isinstance(doc, list):
        return doc
    if isinstance(doc, dict):
        return [doc]
    return [loads_strict(ln) for ln in text.splitlines() if ln.strip()]


# ------------------------------------------- the ledger as a Merkle tree (specs/16, OAA 1.3)
# The tree is RFC 6962 / RFC 9162 §2.1 over the records' hashes; checkpoints, cosignatures and the
# witness protocol are C2SP's (c2sp.org/signed-note, tlog-checkpoint, tlog-cosignature,
# tlog-witness), so a witness that serves other transparency logs can serve an OAA ledger.
EMPTY_TREE_ROOT = hashlib.sha256(b"").digest()
NOTE_ED25519 = 0x01              # the log's own signature on a checkpoint
NOTE_COSIGNATURE_ED25519 = 0x04  # a timestamped witness cosignature
NOTE_COSIGNATURE_MLDSA44 = 0x06  # named so it can be told apart; not checked by this verifier


def leaf_hash(entry: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + entry).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _peak_sizes(size: int) -> list:
    """The sizes of the perfect subtrees that cover `size` leaves, largest (leftmost) first."""
    return [1 << b for b in range(size.bit_length() - 1, -1, -1) if size >> b & 1]


class Tree:
    """A tree as its compact range: the roots of the perfect subtrees that cover its leaves,
    leftmost first. It grows a leaf at a time and can start from the peaks a `ledger_pruned`
    record states for the deleted part (specs/16 §6)."""

    def __init__(self, peaks=None, size: int = 0):
        sizes = _peak_sizes(size)
        peaks = list(peaks or [])
        if len(peaks) != len(sizes) or any(not isinstance(p, bytes) or len(p) != 32 for p in peaks):
            raise VerifyError(f"a tree of {size} leaves has {len(sizes)} peak(s) of 32 bytes, got {len(peaks)}")
        self.size = size
        self._stack = list(zip(peaks, sizes))

    def add(self, entry: bytes) -> None:
        h, n = leaf_hash(entry), 1
        while self._stack and self._stack[-1][1] == n:
            h, n = node_hash(self._stack.pop()[0], h), n * 2
        self._stack.append((h, n))
        self.size += 1

    def root(self) -> bytes:
        if not self._stack:
            return EMPTY_TREE_ROOT
        h = self._stack[-1][0]
        for left, _ in reversed(self._stack[:-1]):
            h = node_hash(left, h)
        return h

    def peaks(self) -> list:
        return [h for h, _ in self._stack]


def tree_root(entries) -> bytes:
    t = Tree()
    for e in entries:
        t.add(e)
    return t.root()


def _split(n: int) -> int:
    """The largest power of two smaller than n (n > 1)."""
    return 1 << ((n - 1).bit_length() - 1)


def _subtree(lh: list, lo: int, hi: int) -> bytes:
    if hi - lo == 1:
        return lh[lo]
    k = _split(hi - lo)
    return node_hash(_subtree(lh, lo, lo + k), _subtree(lh, lo + k, hi))


def inclusion_proof(entries, index: int, size: int) -> list:
    """RFC 9162 §2.1.3.1: the audit path of leaf `index` in the tree of the first `size` entries."""
    if not 0 <= index < size <= len(entries):
        raise VerifyError("inclusion proof: index or size out of range")
    lh = [leaf_hash(e) for e in entries[:size]]

    def path(m: int, lo: int, hi: int) -> list:
        if hi - lo == 1:
            return []
        k = _split(hi - lo)
        if m < k:
            return path(m, lo, lo + k) + [_subtree(lh, lo + k, hi)]
        return path(m - k, lo + k, hi) + [_subtree(lh, lo, lo + k)]
    return path(index, 0, size)


def consistency_proof(entries, old: int, new: int) -> list:
    """RFC 9162 §2.1.4.1: the proof that the tree of the first `old` entries is a prefix of the
    tree of the first `new`. Empty when `old` is 0 or equals `new`."""
    if not 0 <= old <= new <= len(entries):
        raise VerifyError("consistency proof: sizes out of range")
    if old in (0, new):
        return []
    lh = [leaf_hash(e) for e in entries[:new]]

    def sub(m: int, lo: int, hi: int, whole: bool) -> list:
        if m == hi - lo:
            return [] if whole else [_subtree(lh, lo, hi)]
        k = _split(hi - lo)
        if m <= k:
            return sub(m, lo, lo + k, whole) + [_subtree(lh, lo + k, hi)]
        return sub(m - k, lo + k, hi, False) + [_subtree(lh, lo, lo + k)]
    return sub(old, 0, new, True)


def verify_inclusion(entry: bytes, index: int, size: int, proof: list, root: bytes) -> bool:
    """RFC 9162 §2.1.3.2."""
    if not 0 <= index < size:
        return False
    fn, sn, r = index, size - 1, leaf_hash(entry)
    for p in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while fn and not fn & 1:
                    fn, sn = fn >> 1, sn >> 1
        else:
            r = node_hash(r, p)
        fn, sn = fn >> 1, sn >> 1
    return sn == 0 and hmac.compare_digest(r, root)


def verify_consistency(old: int, new: int, old_root: bytes, new_root: bytes, proof: list) -> bool:
    """RFC 9162 §2.1.4.2, with the two cases it leaves to the caller: an empty tree is a prefix
    of every tree, and a tree is consistent with itself only when the roots are equal. Both take
    an empty proof (c2sp.org/tlog-witness)."""
    if not 0 <= old <= new:
        return False
    if old == 0:
        return not proof and old_root == EMPTY_TREE_ROOT and (new > 0 or new_root == EMPTY_TREE_ROOT)
    if old == new:
        return not proof and hmac.compare_digest(old_root, new_root)
    if not proof:
        return False
    path = list(proof)
    if old & (old - 1) == 0:
        path.insert(0, old_root)
    fn, sn = old - 1, new - 1
    while fn & 1:
        fn, sn = fn >> 1, sn >> 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr, sr = node_hash(c, fr), node_hash(c, sr)
            if not fn & 1:
                while fn and not fn & 1:
                    fn, sn = fn >> 1, sn >> 1
        else:
            sr = node_hash(sr, c)
        fn, sn = fn >> 1, sn >> 1
    return sn == 0 and hmac.compare_digest(fr, old_root) and hmac.compare_digest(sr, new_root)


# ---- signed notes and checkpoints
def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64_strict(s: str) -> bytes:
    """Standard base64 with padding, canonical: what was decoded encodes back to the same text."""
    try:
        raw = base64.b64decode(s, validate=True)
    except (ValueError, TypeError):
        raise VerifyError("not base64") from None
    if _b64(raw) != s:
        raise VerifyError("base64 is not in canonical form")
    return raw


def _note_name_ok(name) -> bool:
    return (isinstance(name, str) and 0 < len(name.encode("utf-8")) <= 255
            and not any(c.isspace() or c == "+" or ord(c) < 0x20 for c in name))


def check_oaa_checkpoint(cp: "TreeCheckpoint") -> None:
    """What specs/16 §2 asks of a ledger's checkpoint beyond the C2SP format."""
    if "." not in cp.origin or "/" not in cp.origin:
        raise VerifyError(f"checkpoint of {cp.origin!r}: a ledger's log name is a domain and a path")
    if cp.extensions:
        raise VerifyError(f"checkpoint of {cp.size} records has extension lines, which a ledger's checkpoint "
                          "does not have")
    if cp.size == 0:
        raise VerifyError("a ledger has no empty checkpoint")


def note_key_id(name: str, sig_type: int, pubkey: bytes) -> bytes:
    """c2sp.org/signed-note: the first four bytes of SHA-256(name, LF, signature type, key)."""
    return hashlib.sha256(name.encode("utf-8") + b"\n" + bytes([sig_type]) + pubkey).digest()[:4]


def vkey(name: str, pubkey_hex: str, sig_type: int = NOTE_ED25519) -> str:
    """The verifier key a C2SP witness or client is configured with: for a ledger, its log name
    and instance key (type 0x01); for a witness, its name and key (type 0x04)."""
    if not _note_name_ok(name) or not _is_key_hex(pubkey_hex):
        raise VerifyError("a verifier key needs a name without spaces or '+' and a 64-hex key")
    pub = bytes.fromhex(pubkey_hex)
    return f"{name}+{note_key_id(name, sig_type, pub).hex()}+{_b64(bytes([sig_type]) + pub)}"


def parse_vkey(text: str) -> tuple:
    """(name, signature type, public key hex) of a verifier key; its key id must be the one the
    name, type and key give."""
    parts = text.strip().split("+", 2)
    if len(parts) != 3 or not _note_name_ok(parts[0]):
        raise VerifyError(f"not a verifier key: {text!r}")
    name, kid, raw = parts[0], parts[1], _b64_strict(parts[2])
    if len(raw) < 2:
        raise VerifyError(f"verifier key of {name}: no key")
    sig_type, pub = raw[0], raw[1:]
    if sig_type in (NOTE_ED25519, NOTE_COSIGNATURE_ED25519) and len(pub) != 32:
        raise VerifyError(f"verifier key of {name}: an ed25519 key is 32 bytes")
    if note_key_id(name, sig_type, pub).hex() != kid.lower():
        raise VerifyError(f"verifier key of {name}: the key id is not the one its name and key give")
    return name, sig_type, pub.hex()


@dataclass
class TreeCheckpoint:
    """A parsed checkpoint (c2sp.org/tlog-checkpoint): `text` is the signed note text (origin,
    size, root and any extension lines, each with its line feed), `signatures` the note's
    signature lines as (key name, 4-byte key id, signature bytes)."""
    origin: str
    size: int
    root: bytes
    text: str
    signatures: list
    extensions: list = field(default_factory=list)


def _decimal(s: str) -> int:
    if not s.isascii() or not s.isdigit() or (len(s) > 1 and s[0] == "0"):
        raise VerifyError(f"not a decimal number without leading zeros: {s!r}")
    return int(s)


def checkpoint_text(origin: str, size: int, root: bytes) -> str:
    return f"{origin}\n{size}\n{_b64(root)}\n"


def parse_checkpoint(note: str) -> TreeCheckpoint:
    if not isinstance(note, str) or not note.endswith("\n"):
        raise VerifyError("not a signed note: it does not end with a line feed")
    if any(ord(c) < 0x20 and c != "\n" for c in note):
        raise VerifyError("not a signed note: control characters")
    cut = note.rfind("\n\n")
    if cut < 0:
        raise VerifyError("not a signed note: no blank line before the signatures")
    text, sig_lines = note[:cut + 1], note[cut + 2:].split("\n")[:-1]
    if not sig_lines:
        raise VerifyError("not a signed note: no signature")
    sigs = []
    for ln in sig_lines:
        name, sep, b64 = ln[2:].rpartition(" ")
        if not ln.startswith("— ") or not sep or not _note_name_ok(name):
            raise VerifyError("not a signed note: malformed signature line")
        raw = _b64_strict(b64)
        if len(raw) < 5:
            raise VerifyError("not a signed note: signature too short")
        sigs.append((name, raw[:4], raw[4:]))
    if len({(n, k) for n, k, _ in sigs}) != len(sigs):
        raise VerifyError("checkpoint with two signature lines of one key")
    lines = text.split("\n")[:-1]
    if len(lines) < 3 or any(not ln for ln in lines):
        raise VerifyError("not a checkpoint: it needs an origin, a size and a root hash, and no empty line")
    if not _note_name_ok(lines[0]):
        raise VerifyError("checkpoint with an origin that is not a log name")
    root = _b64_strict(lines[2])
    if len(root) != 32:
        raise VerifyError("checkpoint whose root hash is not 32 bytes")
    return TreeCheckpoint(lines[0], _decimal(lines[1]), root, text, sigs, lines[3:])


def load_checkpoints(text: str) -> list:
    """The signed notes of a file that holds one or several, one after the other (blank lines
    between them are allowed). A note ends with its last signature line."""
    notes, cur, sigs = [], [], False
    for ln in text.split("\n"):
        is_sig = ln.startswith("\u2014 ")
        if sigs and not is_sig:            # the note before this line is complete
            notes.append("\n".join(cur) + "\n")
            cur, sigs = [], False
        if not cur and not ln:
            continue
        cur.append(ln)
        if is_sig and "" in cur:
            sigs = True
    if any(cur):                           # no line feed at the end, or not a note: the parser says which
        notes.append("\n".join(cur) + "\n")
    return notes


def _no_instance_key_as_witness(witnesses, keys) -> None:
    if any(k in keys for k in (witnesses or {}).values()):
        raise VerifyError("an instance key of this gateway is given as a witness key: a gateway does not "
                          "witness its own ledger (specs/16 §3)")


def checked_checkpoint(note: str, pubkey_hex: str, rotations=None, witnesses: dict | None = None,
                       need: int = 0) -> tuple:
    """Without a ledger: a checkpoint signed by the instance key in force at its head (the pinned
    key, or a later one the rotation records lead to) and cosigned by at least `need` trusted
    witnesses. Returns the checkpoint and [(witness, time)]."""
    cp = parse_checkpoint(note)
    check_oaa_checkpoint(cp)
    keys, rots, at, commits, since = key_state(pubkey_hex, rotations)
    _no_instance_key_as_witness(witnesses, keys)
    # specs/16 §2: signed with the key in force after its head record, not with any key of the history
    key = checkpoint_log_key(cp, _from_pinned(_keys_at(cp.size - 1, keys, rots), keys, at,
                                              f"the checkpoint of {cp.size} records"))
    cos = checkpoint_cosigners(cp, witnesses or {})
    r = compromise_reports(rots, commits, since)[0].get(key)
    if r is not None and (cp.size - 1 > r.vouched or _undated_after_retirement(key, rots, [t for _, t in cos])):
        raise VerifyError(f"the checkpoint of {cp.size} records is signed with a key that was reported compromised "
                          f"(rotation at seq {r.seq}); it counts only for records the operator vouches for and "
                          "when a trusted witness cosigned it before that rotation (specs/01 §7.5)")
    if len({n for n, _ in cos}) < need:
        raise VerifyError(f"the checkpoint of {cp.size} records is cosigned by {len({n for n, _ in cos})} "
                          f"trusted witness(es), {need} wanted")
    return cp, cos


def cosignature_message(ts: int, checkpoint_text_: str) -> bytes:
    """What an ed25519 witness signs (c2sp.org/tlog-cosignature): a label, its own time, then the
    checkpoint's note text."""
    return f"cosignature/v1\ntime {ts}\n".encode("ascii") + checkpoint_text_.encode("utf-8")


def checkpoint_log_key(cp: TreeCheckpoint, instance_keys) -> str:
    """The instance key (of those given, hex) that signed this checkpoint as the log. A signature
    line that names one of them and does not verify makes the whole note invalid."""
    found = None
    for key in instance_keys:
        pub = bytes.fromhex(key)
        kid = note_key_id(cp.origin, NOTE_ED25519, pub)
        for name, k, sig in cp.signatures:
            if name == cp.origin and k == kid:
                if not ed25519_ok(key, cp.text.encode("utf-8"), sig.hex()):
                    raise VerifyError(f"checkpoint of size {cp.size}: the log's signature is invalid")
                found = found or key.lower()
    if found is None:
        raise VerifyError(f"checkpoint of size {cp.size} is not signed with the instance key in force there")
    return found


def checkpoint_cosigners(cp: TreeCheckpoint, witnesses: dict) -> list:
    """[(witness name, its time)] for every trusted witness that cosigned this checkpoint.
    `witnesses` maps names to ed25519 public keys (hex). Signatures of keys that are not trusted
    are ignored; one that names a trusted key and does not verify makes the note invalid."""
    out = []
    for wname, key in sorted(witnesses.items()):
        kid = note_key_id(wname, NOTE_COSIGNATURE_ED25519, bytes.fromhex(key))
        for name, k, sig in cp.signatures:
            if name != wname or k != kid:
                continue
            if len(sig) != 8 + 64:
                raise VerifyError(f"cosignature of {wname}: not a timestamp and an ed25519 signature")
            ts = int.from_bytes(sig[:8], "big")
            if not ed25519_ok(key, cosignature_message(ts, cp.text), sig[8:].hex()):
                raise VerifyError(f"cosignature of {wname} on the checkpoint of size {cp.size} is invalid")
            out.append((wname, ts))
    return out


def trusted_witnesses(items) -> dict:
    """Witnesses given as `NAME=<64 hex>` or as verifier keys (`name+id+base64`, type 0x04)."""
    out = {}
    for w in items or []:
        if "=" in w and "+" not in w.partition("=")[0] and _is_key_hex(w.partition("=")[2]):
            name, _, key = w.partition("=")
        else:
            name, sig_type, key = parse_vkey(w)
            if sig_type != NOTE_COSIGNATURE_ED25519:
                raise VerifyError(f"witness {name}: this verifier checks ed25519 cosignatures (key type 04) only")
        if not _note_name_ok(name):
            raise VerifyError(f"--witness wants NAME=<64 hex> or a verifier key, got {w!r}")
        if key.lower() in out.values() and out.get(name) != key.lower():
            # a cosignature does not name its signer: one key under two names would count twice
            raise VerifyError(f"witness {name} has the key of another witness given: one key is one witness")
        out[name] = key.lower()
    return out


def _hex_list(v, what: str) -> list:
    if not isinstance(v, list) or any(not _is_hash_hex(x) for x in v) or len(v) > 63:
        raise VerifyError(f"{what}: not a list of at most 63 hashes (64 hex each)")
    return [bytes.fromhex(x) for x in v]


def check_inclusion(doc: dict, cp: TreeCheckpoint, record_hash_hex: str | None = None) -> dict:
    """An inclusion proof document (specs/16 §5) against a checkpoint: the record with that hash
    is leaf `seq` of the tree the checkpoint commits to."""
    if not isinstance(doc, dict):
        raise VerifyError("not an inclusion proof document")
    seq, size, h = doc.get("seq"), doc.get("size"), doc.get("hash")
    if not _count(seq) or not _count(size) or not _is_hash_hex(h):
        raise VerifyError("inclusion proof without seq, size or hash")
    if doc.get("log") != cp.origin:
        raise VerifyError(f"the proof is of log {doc.get('log')!r}, the checkpoint of {cp.origin!r}")
    if size != cp.size:
        raise VerifyError(f"the proof is for a tree of {size} records, the checkpoint for one of {cp.size}")
    if record_hash_hex is not None and h.lower() != record_hash_hex.lower():
        raise VerifyError("the proof is of another record than the one given")
    if not verify_inclusion(bytes.fromhex(h), seq, size, _hex_list(doc.get("proof"), "inclusion proof"), cp.root):
        raise VerifyError(f"inclusion proof invalid: seq {seq} with that hash is not in the tree of size {size}")
    return {"log": cp.origin, "seq": seq, "size": size, "hash": h.lower()}


def check_consistency(doc: dict, old: TreeCheckpoint, new: TreeCheckpoint) -> dict:
    """A consistency proof document (specs/16 §5) between two checkpoints of one log: the later
    tree only added records to the earlier one."""
    if not isinstance(doc, dict) or not _count(doc.get("old")) or not _count(doc.get("new")):
        raise VerifyError("not a consistency proof document")
    if old.origin != new.origin or doc.get("log") != old.origin:
        raise VerifyError("the two checkpoints and the proof are not of one log")
    if (doc["old"], doc["new"]) != (old.size, new.size):
        raise VerifyError(f"the proof is from {doc['old']} to {doc['new']} records, the checkpoints are of "
                          f"{old.size} and {new.size}")
    if not verify_consistency(old.size, new.size, old.root, new.root,
                              _hex_list(doc.get("proof"), "consistency proof")):
        raise VerifyError(f"consistency proof invalid: the tree of {new.size} records does not extend the one "
                          f"of {old.size}")
    return {"log": old.origin, "old": old.size, "new": new.size}


@dataclass
class TreeReport:
    ok: bool
    size: int = 0                # the ledger's own tree: one leaf per seq, deleted ones included
    root: str | None = None      # its root hash, hex
    checked: int = 0             # checkpoints the ledger agrees with
    before_retained: int = 0     # the checkpoint's tree ends inside the deleted part (specs/12)
    lost_in_restore: int = 0     # the checkpoint pinned records a recorded restore lost (specs/01 §3.1)
    witnesses: list = field(default_factory=list)
    latest: tuple | None = None  # (size, earliest witness time, witnesses) of the largest agreed checkpoint
    problems: list = field(default_factory=list)
    notes: list = field(default_factory=list)


def audit_tree(lines, checkpoints, pubkey_hex: str, witnesses: dict | None = None, rotations=None,
               log: str | None = None, need: int = 0) -> TreeReport:
    """Check a full ledger against tree checkpoints (specs/16 §7).

    The ledger must verify. Its tree is rebuilt, a leaf per record, starting from the peaks a
    deletion left (specs/16 §6). Every checkpoint must be signed with the instance key in force
    at its head, and the tree of that size must have exactly its root. Cosignatures of trusted
    witnesses are checked and dated; with `need`, the largest agreed checkpoint must carry that
    many. Two checkpoints of one size with different roots are a split view, ledger or not."""
    witnesses = witnesses or {}
    lines = [ln for ln in lines if ln.strip()]
    led = verify_ledger(lines, pubkey_hex, rotations=rotations)
    if not led.ok:
        return TreeReport(False, problems=[f"ledger does not verify: {led.error}"])
    rots = _rotations_in(lines, rotations)
    keys = led.keys or [pubkey_hex.lower()]
    recs = [loads_strict(ln) for ln in lines]
    first = recs[0]["seq"]
    rep = TreeReport(True)
    if len(set(witnesses.values())) != len(witnesses):
        return TreeReport(False, problems=["two trusted witnesses have one key: one key is one witness"])
    try:
        _no_instance_key_as_witness(witnesses, keys)
    except VerifyError as e:
        return TreeReport(False, problems=[str(e)])
    cps = []
    for i, text in enumerate(checkpoints, 1):
        try:
            cps.append(parse_checkpoint(text))
        except VerifyError as e:
            rep.problems.append(f"checkpoint {i}: {e}")
    logs = sorted({c.origin for c in cps})
    if log is None and len(logs) > 1:
        rep.problems.append(f"checkpoints of {len(logs)} logs ({', '.join(logs)}): say which log this ledger is")
        cps = []
    elif log is not None:
        cps = [c for c in cps if c.origin == log]
    seen = {c.size for c in cps}
    # the ledger's tree, and its root at every size a checkpoint names
    try:
        if first > 0:
            p = next((r for r in reversed(recs) if r.get("action") == LEDGER_PRUNED
                      and r.get("through_seq") == first - 1), None)
            peaks = p.get("tree_peaks") if p else None
            if peaks is None:
                raise VerifyError(f"the records before seq {first} were deleted without their tree hashes "
                                  "(tree_peaks, specs/16 §6): the tree cannot be rebuilt")
            tree = Tree(_hex_list(peaks, "tree_peaks"), first)
        else:
            tree = Tree()
    except VerifyError as e:
        rep.problems.append(str(e))
        rep.ok = False
        return rep
    roots = {tree.size: tree.root()}
    by_seq = {}
    for r in recs:
        tree.add(bytes.fromhex(r["hash"]))
        by_seq[r["seq"]] = r
        if tree.size in seen:
            roots[tree.size] = tree.root()
    rep.size, rep.root = tree.size, tree.root().hex()
    restores = [r for r in recs if r.get("action") == LEDGER_RESTORED]
    names = set()
    signed: list = []                  # checkpoints the gateway signed, with their trusted cosigners
    undated: set = set()               # of those, the ones a retired key signed and no witness dates
    for c in cps:
        try:
            check_oaa_checkpoint(c)
            key = checkpoint_log_key(c, _keys_at(c.size - 1, keys, rots))
            cos = checkpoint_cosigners(c, witnesses)
            signed.append((c, cos))
            if _undated_after_retirement(key, rots, [t for _, t in cos]) is not None:
                undated.add(id(c))
        except VerifyError as e:
            rep.problems.append(str(e))
    by_size: dict = {}
    for c, _ in signed:                # a split view is proved only by checkpoints that verify,
        if id(c) not in undated:       # signed while their key was the gateway's
            by_size.setdefault(c.size, set()).add(c.root)
    rep.problems.extend(f"split view: {len(r)} different roots for the tree of {size} records"
                        for size, r in sorted(by_size.items()) if len(r) > 1)
    unproven = 0
    for c, cos in signed:
        where = f"checkpoint of {c.size} records"
        names.update(n for n, _ in cos)
        times = [t for _, t in cos]
        if c.size < first:
            rep.before_retained += 1
            continue

        def lost(c=c, times=times) -> bool:
            # A recorded restore explains the disagreement (specs/16 §8) only for a checkpoint that
            # a trusted witness dated before the restore: one nobody dated may have been signed
            # at any time, also after it.
            return bool(times) and any(
                r["restored_through_seq"] + 1 < c.size
                and (r.get("lost_through_seq") is None or r["lost_through_seq"] >= c.size - 1)
                and all(t < r["ts"] for t in times) for r in restores)
        differs = (f"the ledger ends at {tree.size} (cut short after it was signed)" if c.size > tree.size
                   else "the ledger's tree of that size has another root (the ledger was changed after the "
                        "checkpoint was signed)" if roots[c.size] != c.root else None)
        if differs:
            if lost():
                rep.lost_in_restore += 1
            elif id(c) in undated:
                unproven += 1          # whoever kept a retired key can sign this at any time
            else:
                rep.problems.append(f"{where}: {differs}")
            continue
        head = by_seq.get(c.size - 1)
        late = [t for t in times if head is not None and _int(head.get("ts")) and head["ts"] > t + WITNESS_LEEWAY_SECS]
        if late:
            rep.problems.append(f"{where}: its head record's ts {head['ts']} is later than the time a witness "
                                f"cosigned it ({min(late)})")
            continue
        rep.checked += 1
        if cos and (rep.latest is None or c.size > rep.latest[0]):
            rep.latest = (c.size, min(times), sorted({n for n, _ in cos}))
    rep.witnesses = sorted(names)
    if rep.lost_in_restore:
        rep.notes.append(f"{rep.lost_in_restore} checkpoint(s) pinned records that a recorded restore lost "
                         "(specs/01 §3.1)")
    if unproven:
        rep.notes.append(f"{unproven} checkpoint(s) that disagree with the ledger are signed with a key the "
                         "gateway has since replaced, and no trusted witness dated them before that rotation: "
                         "they prove nothing, because whoever kept that key can sign them at any time "
                         "(specs/16 §9)")
    if need and (rep.latest is None or len(rep.latest[2]) < need):
        have = len(rep.latest[2]) if rep.latest else 0
        rep.problems.append(f"no agreed checkpoint is cosigned by {need} trusted witness(es) (most: {have})")
    rep.ok = not rep.problems
    return rep


# ------------------------------------------------------- COSE envelope (specs/17, OAA 1.3)
# An OAA receipt or decision record inside a COSE_Sign1 (RFC 9052), with the protected header a
# SCITT Signed Statement has (RFC 9943 §6). The payload is the same canonical JSON as without it.
COSE_ALG_ED25519 = -19          # RFC 9864: Ed25519, fully specified
COSE_ALG_EDDSA = -8             # RFC 9053: EdDSA, accepted from envelopes made before RFC 9864
COSE_RECEIPT_TYPE = "application/oaa-receipt+json"
COSE_RECORD_TYPE = "application/oaa-record+json"


def _cbor_head(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([major << 5 | n])
    for code, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << 8 * size:
            return bytes([major << 5 | code]) + n.to_bytes(size, "big")
    raise VerifyError("number too large for CBOR")


def cbor_encode(v) -> bytes:
    """Deterministic CBOR (RFC 8949 §4.2) of what an envelope holds: integers, byte and text
    strings, arrays, maps and (tag, value) tuples."""
    if isinstance(v, bool) or v is None or isinstance(v, float):
        raise VerifyError("an OAA envelope holds no CBOR simple values or floats")
    if isinstance(v, int):
        return _cbor_head(0, v) if v >= 0 else _cbor_head(1, -1 - v)
    if isinstance(v, bytes):
        return _cbor_head(2, len(v)) + v
    if isinstance(v, str):
        raw = v.encode("utf-8")
        return _cbor_head(3, len(raw)) + raw
    if isinstance(v, list):
        return _cbor_head(4, len(v)) + b"".join(cbor_encode(x) for x in v)
    if isinstance(v, dict):
        items = sorted((cbor_encode(k), cbor_encode(x)) for k, x in v.items())
        return _cbor_head(5, len(items)) + b"".join(k + x for k, x in items)
    if isinstance(v, tuple) and len(v) == 2:
        return _cbor_head(6, v[0]) + cbor_encode(v[1])
    raise VerifyError(f"cannot encode {type(v).__name__} as CBOR")


def cbor_decode(data: bytes):
    """The one value `data` holds, read strictly: definite lengths, shortest heads, no duplicate
    map keys, nothing after it. Tags come back as (tag, value)."""
    def item(i: int, depth: int):
        if depth > 16 or i >= len(data):
            raise VerifyError("CBOR: truncated or nested too deep")
        major, info = data[i] >> 5, data[i] & 31
        i += 1
        if info < 24:
            n = info
        elif info in (24, 25, 26, 27):
            size = 1 << (info - 24)
            if i + size > len(data):
                raise VerifyError("CBOR: truncated")
            n = int.from_bytes(data[i:i + size], "big")
            i += size
            if n < 24 or (size > 1 and n < 1 << 8 * (size // 2)):
                raise VerifyError("CBOR: a length or number is not in its shortest form")
        else:
            raise VerifyError("CBOR: indefinite lengths and reserved heads are not allowed")
        if major == 0:
            return n, i
        if major == 1:
            return -1 - n, i
        if major in (2, 3):
            if i + n > len(data):
                raise VerifyError("CBOR: truncated string")
            raw = data[i:i + n]
            try:
                return (raw if major == 2 else raw.decode("utf-8")), i + n
            except UnicodeDecodeError:
                raise VerifyError("CBOR: a text string is not UTF-8") from None
        if major == 4:
            out = []
            for _ in range(n):
                x, i = item(i, depth + 1)
                out.append(x)
            return out, i
        if major == 5:
            out = {}
            for _ in range(n):
                k, i = item(i, depth + 1)
                if not isinstance(k, (int, str)) or isinstance(k, bool) or k in out:
                    raise VerifyError("CBOR: a map key is repeated or is not a number or text")
                out[k], i = item(i, depth + 1)
            return out, i
        if major == 6:
            x, i = item(i, depth + 1)
            return (n, x), i
        raise VerifyError("CBOR: simple values and floats are not allowed")
    value, end = item(0, 0)
    if end != len(data):
        raise VerifyError("CBOR: bytes after the value")
    return value


def cose_sig_structure(protected: bytes, payload: bytes) -> bytes:
    """What a COSE_Sign1 signature is over (RFC 9052 §4.4), with no external data."""
    return cbor_encode(["Signature1", protected, b"", payload])


def cose_protected(pubkey_hex: str, content_type: str, iss: str, sub: str, alg: int = COSE_ALG_ED25519) -> bytes:
    """The protected header of an OAA envelope (specs/17 §2), encoded."""
    return cbor_encode({1: alg, 3: content_type, 4: bytes.fromhex(pubkey_hex), 15: {1: iss, 2: sub}})


def cose_subject(body: dict, log: str) -> str:
    """Whom an envelope is about: the request, or the gateway itself when it belongs to none."""
    return body["req"] if isinstance(body.get("req"), str) and body["req"] else log


def verify_cose(data: bytes, pubkey_hex: str, log: str | None = None, rotations=None, request=None,
                policy=None, sent: bytes | None = None) -> dict:
    """Verify an OAA COSE envelope (specs/17 §3) with the pinned instance key, or with a later key
    that the given rotation records lead to. Returns {"type": "receipt" | "record", "iss", "sub",
    "pubkey", "body"}; the payload is checked as what its content type says. For a receipt,
    `request`, `policy` and `sent` are checked as verify_receipt checks them."""
    try:
        doc = cbor_decode(data)
    except VerifyError:
        raise
    if isinstance(doc, tuple):
        if doc[0] != 18:
            raise VerifyError(f"not a COSE_Sign1: CBOR tag {doc[0]}")
        doc = doc[1]
    if not (isinstance(doc, list) and len(doc) == 4 and isinstance(doc[0], bytes) and isinstance(doc[1], dict)
            and isinstance(doc[2], bytes) and isinstance(doc[3], bytes)):
        raise VerifyError("not a COSE_Sign1 with an attached payload")
    protected, _, payload, sig = doc
    head = cbor_decode(protected)
    if not isinstance(head, dict) or cbor_encode(head) != protected:
        raise VerifyError("the protected header is not a deterministically encoded map")
    if head.get(1) not in (COSE_ALG_ED25519, COSE_ALG_EDDSA):
        raise VerifyError(f"algorithm {head.get(1)!r}: an OAA envelope is signed with Ed25519 (-19, or -8)")
    ctype, kid, cwt = head.get(3), head.get(4), head.get(15)
    if ctype not in (COSE_RECEIPT_TYPE, COSE_RECORD_TYPE):
        raise VerifyError(f"content type {ctype!r} is not an OAA receipt or record")
    if not isinstance(kid, bytes) or len(kid) != 32:
        raise VerifyError("the key id is not an instance key's 32 bytes")
    if not isinstance(cwt, dict) or not isinstance(cwt.get(1), str) or not isinstance(cwt.get(2), str):
        raise VerifyError("the protected header names no issuer and subject (CWT claims 1 and 2)")
    if 2 in head:                       # crit: this verifier understands no critical extension
        raise VerifyError("the envelope marks header parameters as critical that this verifier does not know")
    keys, rots, at, commits, since = key_state(pubkey_hex, rotations)
    if kid.hex() not in keys[at:]:      # rotation records lead forward from the pinned key, never back
        raise VerifyError("the envelope is signed with a key that is not the pinned one, and no rotation "
                          "record given leads to it")
    reported = compromise_reports(rots, commits, since)[0]
    if kid.hex() in reported:
        raise VerifyError(f"the envelope is signed with a key that was reported compromised (rotation at seq "
                          f"{reported[kid.hex()].seq}): on its own it proves nothing. Check the record's place in "
                          "the ledger, or in a checkpoint cosigned before that rotation (specs/01 §7.5)")
    if not ed25519_ok(kid.hex(), cose_sig_structure(protected, payload), sig.hex()):
        raise VerifyError("envelope signature invalid")
    if log is not None and cwt[1] != log:
        raise VerifyError(f"the envelope is of {cwt[1]!r}, not of {log!r}")
    try:
        body = loads_strict(payload.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise VerifyError("the payload is not JSON") from None
    if not isinstance(body, dict) or canonical(body).encode("utf-8") != payload:
        raise VerifyError("the payload is not canonical JSON")
    if cwt[2] != cose_subject(body, cwt[1]):
        raise VerifyError("the subject is not the payload's request (or, without one, the issuer)")
    if ctype == COSE_RECEIPT_TYPE:
        if "route" not in body or "policy" not in body:
            raise VerifyError("not a receipt: the payload has no route and policy")
        # a receipt is issued, and enveloped, under the key in force after the head it pins
        if _count(body.get("ledger_seq")) and kid.hex() not in _keys_at(body["ledger_seq"], keys, rots):
            raise VerifyError(f"the envelope's key was not the instance key in force at the head the receipt "
                              f"pins (seq {body['ledger_seq']})")
        if request is not None and body.get("request_sha256") != canonical_sha256(request):
            raise VerifyError("the receipt is not for this request (request_sha256)")
        check_receipt_12(body, policy, sent)
        kind = "receipt"
    else:
        h, rsig = body.get("hash"), body.get("sig")
        if not _count(body.get("seq")) or not isinstance(h, str) or record_hash(body) != h.lower():
            raise VerifyError("not a decision record: no seq, or its hash is not the hash of its body")
        # the record's own signature is by the key in force at its seq: the envelope's key, or an
        # earlier one, from the pinned key on, when the gateway rotated since
        epoch = sum(1 for r in rots if r.seq < body["seq"])
        if epoch < at:
            raise VerifyError(f"the record at seq {body['seq']} is from before the pinned key came into use: "
                              "rotation records do not lead back to it")
        if keys.index(kid.hex()) < epoch:
            raise VerifyError("the envelope's key was replaced before the record inside was written")
        if not isinstance(rsig, str) or not ed25519_ok(keys[epoch], h.encode("ascii"), rsig):
            raise VerifyError(f"the record inside is not signed with the instance key in force at seq {body['seq']}")
        if keys[epoch] in reported:
            raise VerifyError(f"the record inside is signed with a key that was reported compromised (rotation at "
                              f"seq {reported[keys[epoch]].seq}): on its own it proves nothing (specs/01 §7.5)")
        kind = "record"
    return {"type": kind, "iss": cwt[1], "sub": cwt[2], "pubkey": kid.hex(), "body": body}


def verify_posture(doc: dict, pinned_pubkey_hex: str) -> dict:
    """Verify a posture attestation document (specs/02) against the pinned instance key; return
    the attestation body. Without a pinned key the document only vouches for itself."""
    if isinstance(doc, dict) and "document" in doc and "attestation" not in doc:
        doc = doc["document"]                       # the vector file wraps the document
    try:
        body, sig, pub = doc["attestation"], doc["sig"], doc["pubkey"]
    except (KeyError, TypeError):
        raise VerifyError("document must carry attestation, sig and pubkey") from None
    if not pinned_pubkey_hex:
        raise VerifyError("a posture attestation must be checked against a pinned instance key")
    if not isinstance(pub, str) or pub.lower() != pinned_pubkey_hex.lower():
        raise VerifyError("attestation is signed by a different key than the pinned one")
    if not isinstance(body, dict) or "ledger" not in body or "config_hash" not in body:
        raise VerifyError("not a posture attestation: the signed body has no ledger and config_hash")
    if body.get("pubkey") not in (None, pub):
        raise VerifyError("attestation body names a different key than its envelope")
    if not ed25519_ok(pub, canonical(body).encode("utf-8"), sig):
        raise VerifyError("attestation signature invalid")
    for f in ("build", "front_build"):
        if f in body:
            b = body[f]
            if not isinstance(b, dict) or not (b.get("sha256") is None or _hex64(b.get("sha256"))):
                raise VerifyError(f"{f} is not an object with a 64-hex sha256")
    return body


def check_posture_build(body: dict, binary: bytes) -> None:
    """specs/02 §2 step 7 (OAA 1.2): the posture's `build.sha256` is the hash of the binary the
    verifier trusts (published, or rebuilt from `build.source` at `build.commit`)."""
    b = body.get("build")
    if not isinstance(b, dict) or not b.get("sha256"):
        raise VerifyError("the posture names no build to check the binary against")
    if b["sha256"] != hashlib.sha256(binary).hexdigest():
        raise VerifyError("the posture's build.sha256 is not of this binary")


def _detail_value(detail, key: str):
    """The value of `key=` in a record's space-separated detail."""
    for part in str(detail or "").split():
        if part.startswith(key + "="):
            return part[len(key) + 1:]
    return None


def check_posture_ledger(body: dict, lines, pubkey_hex: str | None = None, rotations=None,
                         allow_gaps: bool = False) -> list:
    """specs/02 §2 steps 4 to 6: a verified posture (`verify_posture`) against the ledger. The ledger
    is verified first. Returns notes; raises VerifyError when a step fails."""
    lines = [ln for ln in lines if ln.strip()]
    led = verify_ledger(lines, pubkey_hex, allow_gaps, None, rotations)
    if not led.ok:
        raise VerifyError(f"ledger does not verify: {led.error}")
    ledger = body.get("ledger") or {}
    nxt, head = ledger.get("next_seq"), ledger.get("head_hash")
    if not _int(nxt) or not isinstance(head, str):
        raise VerifyError("the posture names no ledger.next_seq and head_hash")
    recs = [loads_strict(ln) for ln in lines]
    by_seq = {r["seq"]: r for r in recs}
    notes = []
    # step 4: the binding
    if nxt == 0:
        notes.append("the posture binds to an empty ledger")
    elif nxt - 1 in by_seq:
        if by_seq[nxt - 1]["hash"].lower() != head.lower():
            raise VerifyError(f"the record at seq {nxt - 1} is not the head the posture binds to")
    elif nxt - 1 > max(by_seq):
        raise VerifyError(f"the ledger ends at seq {max(by_seq)}, before the posture's head (seq {nxt - 1})")
    else:
        notes.append(f"the posture's head (seq {nxt - 1}) is not in this file: the binding cannot be checked")
    # step 5: the config_hash is the one the ledger last named before next_seq
    named = [r for r in recs if r["seq"] < nxt and r.get("action") in (GATEWAY_STARTED, CONFIG_CHANGED)]
    if named:
        last = named[-1]
        stated = _detail_value(last.get("detail"), "config_hash")
        have = body.get("config_hash") or "none"
        if stated is None:
            notes.append(f"the {last['action']} record at seq {last['seq']} names no config_hash")
        elif stated.lower() != str(have).lower():
            msg = (f"the posture's config_hash is not the one the ledger last named before its head "
                   f"({last['action']} at seq {last['seq']})")
            if any(r.get("action") == CONFIG_CHANGED for r in recs):
                raise VerifyError(msg)
            notes.append(msg + "; the ledger has no config_changed record, so it may come from a gateway "
                         "that did not write them (specs/01 §4.1)")
    else:
        notes.append("the ledger holds no gateway_started or config_changed record before the posture's head: "
                     "the config_hash cannot be checked against it")
    # step 6: first_seq
    first = ledger.get("first_seq")
    if _int(first) and not allow_gaps and first > min(by_seq):
        raise VerifyError(f"the posture says the ledger starts at seq {first}, but it holds seq {min(by_seq)}")
    return notes


# ------------------------------------------------- governance statements
def verify_statement(doc: dict, pinned_pubkey_hex: str, now: int | None = None, max_age: int = 600) -> dict:
    """A gateway's governance statement for a caller (specs/02 §5), against the pinned instance
    key. Returns the statement. `now` checks that it is recent."""
    try:
        body, sig, pub = doc["statement"], doc["sig"], doc["pubkey"]
    except (KeyError, TypeError):
        raise VerifyError("document must carry statement, sig and pubkey") from None
    if not pinned_pubkey_hex or str(pub).lower() != pinned_pubkey_hex.lower():
        raise VerifyError("the statement is signed by a different key than the pinned one")
    if not isinstance(body, dict) or body.get("kind") != "governance":
        raise VerifyError("not a governance statement")
    if not ed25519_ok(pub, canonical(body).encode("utf-8"), sig):
        raise VerifyError("statement signature invalid")
    if now is not None and abs(now - int(body.get("ts") or 0)) > max_age:
        raise VerifyError("the statement is not recent")
    statement_policy(body)
    return body


def _is_sha256_hex(v) -> bool:
    return isinstance(v, str) and len(v) == 64 and all(c in "0123456789abcdef" for c in v)


def statement_policy(statement: dict) -> tuple:
    """(policy.hash, policy.document) a governance statement names for its caller, each None when
    left out (specs/02 §5, OAA 1.5). The hash is 64 lowercase hex, the document an object whose
    canonical_sha256 is the hash, and a document never comes without the hash."""
    pol = statement.get("policy")
    if not isinstance(pol, dict) or ("hash" not in pol and "document" not in pol):
        return None, None
    h = pol.get("hash")
    if not _is_sha256_hex(h):
        raise VerifyError("the statement's policy.hash is missing or not 64 lowercase hex")
    if "document" not in pol:
        return h, None
    doc = pol["document"]
    if not isinstance(doc, dict):
        raise VerifyError("the statement's policy.document is not an object")
    if canonical_sha256(doc) != h:
        raise VerifyError("the statement's policy.document is not the document policy.hash is of")
    return h, doc


def receipt_against_statement(receipt_body: dict, statement: dict) -> str:
    """A verified receipt's `policy_hash` against the verified statement for the same caller
    (specs/02 §5, specs/03 §2 step 6, OAA 1.5). Returns `matches`; `not compared` (one of them names
    no policy); `statement older` (signed before the receipt: ask for a fresh statement and compare
    again); `another configuration` (the config_hash differs: they cannot be compared); `another
    version` (the gateway's `ver` differs: a release may compute the hash another way). Raises when
    a statement signed at or after the receipt names another policy under the same configuration
    and version."""
    stated, _doc = statement_policy(statement)
    ph = receipt_body.get("policy_hash")
    if stated is None or ph is None:
        return "not compared"
    if ph == stated:
        return "matches"
    try:
        older = int(statement.get("ts")) < int(receipt_body.get("ts"))
    except (TypeError, ValueError):
        older = True
    if older:
        return "statement older"
    if receipt_body.get("config_hash") != statement.get("config_hash"):
        return "another configuration"
    if receipt_body.get("ver") != statement.get("ver"):
        return "another version"
    raise VerifyError("the receipt names another policy than the statement under the same configuration "
                      "and version")


POLICY_DEFAULTS = {
    "enabled": True, "action": "block", "fail_closed": True, "rules": {},
    "require_attestation": False, "require_attested_requests": False, "require_attestation_tools": False,
    "attestation_max_age_secs": 300, "attestation_fail": "block", "attestation_guard_max_score": 1.0,
    "attestation_triage": True, "attestation_private_threshold": "confidential",
    "attestation_private_fallback": "frontier", "client_flag_action": "block", "span_enforcement": False,
}
SANDBOX_DEFAULTS = {
    "require": False, "fail": "block", "evidence": "voucher", "allowed_network_modes": ["none", "proxy", "open"],
    "egress_allowlist": [], "require_readonly_config": False, "voucher_max_age_secs": 86400,
    "require_bound_key": False, "allowed_images": [], "exempt_agents": [],
}
RULE_DEFAULTS = {"enabled": True, "severity": "medium", "description": "", "examples": []}


def policy_object(policy: dict) -> dict:
    """The document `policy_hash` is of (specs/03 §1, OAA 1.5): every field of the specs/10 §1
    `policy` object, the profile's values over the defaults of §1, and no other field."""
    if not isinstance(policy, dict):
        raise VerifyError("a policy is an object")
    out = {k: policy.get(k, v) for k, v in POLICY_DEFAULTS.items()}
    rules = policy.get("rules") or {}
    if not isinstance(rules, dict):
        raise VerifyError("a policy's rules are an object")
    out["rules"] = {name: dict(RULE_DEFAULTS, **(r or {})) for name, r in rules.items()}
    sandbox = policy.get("sandbox") or {}
    if not isinstance(sandbox, dict):
        raise VerifyError("a policy's sandbox is an object")
    out["sandbox"] = {k: sandbox.get(k, v) for k, v in SANDBOX_DEFAULTS.items()}
    return out


def keeps_private_turns(statement: dict) -> bool:
    """Does the gateway keep a turn marked private off frontier models (specs/02 §5)?

    Warn mode needs no exception here: a failed attestation's privacy label, when it can be
    decoded, still makes the turn private (specs/04 §4), so `kept_on: guard` holds; and a gateway
    in warn mode does not sign `otherwise: refuse`."""
    rule = statement.get("private_turns") or {}
    kept_on = rule.get("kept_on") if isinstance(rule.get("kept_on"), list) else []
    # a guard the operator runs for the customer reads the turn before masking: not kept (02 §5)
    if "guard_hosted" in kept_on:
        return False
    return bool(rule.get("honoured")) and (rule.get("otherwise") == "refuse" or "guard" in kept_on)


# ------------------------------------------------------ control-plane payload
def verify_payload(raw: bytes, signature_hex: str | None, pubkey_hex: str, now: int,
                   last_issued: int = 0, max_age: int = 300) -> dict:
    """A signed control-plane payload (specs/10 §3): the signature over the exact bytes, a recent
    `issued_at` that is not older than the last accepted one. Returns the parsed payload."""
    if not signature_hex:
        raise VerifyError("payload is not signed")
    if not ed25519_ok(pubkey_hex, raw, signature_hex.strip()):
        raise VerifyError("payload signature does not verify")
    doc = loads_strict(raw.decode("utf-8"))
    issued = doc.get("issued_at") if isinstance(doc, dict) else None
    if isinstance(issued, bool) or not isinstance(issued, int):
        raise VerifyError("signed payload carries no issued_at")
    if issued + max_age < now or issued > now + 60:
        raise VerifyError("signed payload is not recent")
    if issued < last_issued:
        raise VerifyError("signed payload is older than the last accepted one (replayed)")
    return doc


# ------------------------------------------------------------ customer guards
GUARD_REQUEST_TAG = "oaa-guard-request-v1"


def guard_request_message(path: str, tenant: str, ts: str, nonce: str, body: bytes) -> bytes:
    """What a gateway signs for one request to a guard (specs/11 §7)."""
    return "\n".join([GUARD_REQUEST_TAG, path, tenant, str(ts), nonce, sha256_hex(body)]).encode("utf-8")


def verify_guard_request(path: str, headers: dict, body: bytes, gateway_pubkey_hex: str, now: int,
                         window: int = 300) -> None:
    """A guard's check of the gateway's signature on a request (specs/11 §7). The headers are read
    under their `oaa-` names or their earlier `x-malgra-` names (specs/00 §2.1)."""
    h = {k.lower(): v for k, v in headers.items()}

    def get(name: str, default=None):
        new, old = h.get("oaa-" + name), h.get("x-malgra-" + name)
        if new is not None and old is not None and new != old:
            raise VerifyError(f"the request carries oaa-{name} and x-malgra-{name} with different values")
        return new if new is not None else (old if old is not None else default)
    ts, nonce, sig = get("request-ts"), get("request-nonce"), get("request-sig")
    if not (ts and nonce and sig):
        raise VerifyError("the request is not signed by the gateway")
    if abs(now - int(ts)) > window:
        raise VerifyError("the gateway's signature is not recent")
    msg = guard_request_message(path, get("tenant", ""), ts, nonce, body)
    if not ed25519_ok(gateway_pubkey_hex, msg, sig):
        raise VerifyError("the gateway's signature does not verify")


def verify_guard_verdict(envelope: dict, request, guard_public_key_pem: str, *, audience: list,
                         guard_id: str, now: int) -> dict:
    """A guard's answer to /v1/guard/evaluate (specs/11 §2): the token verifies with the guard's
    key, is bound to this request, carries one `customer.guard` check, and the envelope's `pii`
    agrees with the signed labels. Returns the check."""
    claims = verify_request_attestation(envelope.get("attestation") or "", request,
                                        public_key_pem=guard_public_key_pem, audience=audience,
                                        now=now, subject=guard_id)
    checks = [c for c in claims.get("checks") or [] if isinstance(c, dict) and c.get("name") == "customer.guard"]
    if len(checks) != 1:
        raise VerifyError("the verdict carries no single customer.guard check")
    labels = checks[0].get("labels") or {}
    kinds = [str(k).upper() for k in labels.get("pii_kinds") or []]
    pii = envelope.get("pii") or []
    for p in pii:
        if str((p or {}).get("kind", "")).upper() not in kinds:
            raise VerifyError("the envelope names a PII kind the signed labels do not")
    if "pii_count" in labels and labels["pii_count"] != len(pii):
        raise VerifyError("the envelope does not match the signed pii_count")
    if pii and "pii_count" not in labels:
        # values to mask that no signature counts could have been added on the way (specs/11 §2)
        raise VerifyError("the envelope carries PII values but no signed pii_count")
    return checks[0]


# ------------------------------------------------------- sandbox vouchers
def verify_voucher(token: str, launchers: dict[str, str], max_age_secs: int = 86400,
                   now: int | None = None) -> dict:
    """Verify an `sbx1.` voucher (specs/05) against registered launcher keys {id: hex}."""
    now = int(time.time()) if now is None else now
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise VerifyError("voucher is not <prefix>.<body>.<sig>")
    prefix, b64, sig = parts
    if prefix != VOUCHER_PREFIX:
        raise VerifyError(f"unknown voucher version '{prefix}'")
    try:
        canon = b64url_decode(b64)
        body = loads_strict(canon.decode("utf-8"))
    except ValueError as e:
        raise VerifyError(f"voucher body unreadable: {e}") from None
    if body.get("v") != 1:
        raise VerifyError(f"unsupported voucher body version {body.get('v')}")
    key = launchers.get(body.get("launcher"))
    if not key:
        raise VerifyError(f"launcher '{body.get('launcher')}' is not registered")
    if not ed25519_ok(key, canon, sig):
        raise VerifyError(f"voucher signature invalid for launcher '{body.get('launcher')}'")
    iat, exp = body.get("iat"), body.get("exp")
    if not isinstance(iat, int) or not isinstance(exp, int):
        raise VerifyError("voucher iat/exp missing")
    if iat > now + CLOCK_LEEWAY_SECS:
        raise VerifyError("voucher iat is in the future")
    if now >= exp:
        raise VerifyError(f"voucher expired {now - exp}s ago")
    if exp - iat > max_age_secs:
        raise VerifyError(f"voucher lifetime {exp - iat}s exceeds max {max_age_secs}s")
    return body


SANDBOX_PROOF_TAG = "oaa-sandbox-proof-v1"


def sandbox_proof_message(jti: str, prompt_sha256: str | None, mcp) -> bytes:
    """The bytes a sandbox key signs for one attestation (specs/05 §3)."""
    return "\n".join([SANDBOX_PROOF_TAG, jti or "", prompt_sha256 or "",
                      canonical_sha256(mcp if mcp is not None else [])]).encode("utf-8")


def verify_sandbox_proof(voucher_body: dict, claims: dict) -> bool:
    """specs/05 §2 step 6: a voucher with `cnf` needs a valid proof in the attestation's
    `env.sandbox.proof`. Returns True when a proof was required and verified, False when the
    voucher has no sandbox key."""
    cnf = voucher_body.get("cnf")
    if not cnf:
        return False
    proof = ((claims.get("env") or {}).get("sandbox") or {}).get("proof")
    if not proof:
        raise VerifyError("the voucher has a sandbox key but the attestation carries no proof")
    msg = sandbox_proof_message(claims.get("jti") or "", claims.get("prompt_sha256"), claims.get("mcp"))
    if not ed25519_ok(cnf, msg, proof):
        raise VerifyError("sandbox proof invalid")
    return True


# --------------------------------------------------- request attestations
ATTESTATION_TYP = "oaa-att+jwt"      # the JWS `typ` of a request attestation (specs/04 §1)


def _jwt_parts(token: str):
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise VerifyError("attestation is not a JWS compact token")
    try:
        header = loads_strict(b64url_decode(parts[0]).decode("utf-8"))
        claims = loads_strict(b64url_decode(parts[1]).decode("utf-8"))
        sig = b64url_decode(parts[2])
    except ValueError as e:
        raise VerifyError(f"attestation unreadable: {e}") from None
    return header, claims, sig, f"{parts[0]}.{parts[1]}".encode("ascii")


def verify_request_attestation(token: str, body=None, *, public_key_pem: str | None = None,
                               hmac_secret: str | None = None, audience: list[str] | None = None,
                               now: int | None = None, leeway: int = 30,
                               max_token_age: int | None = 300, subject: str | None = None,
                               tool: str | None = None, arguments=None,
                               launchers: dict[str, str] | None = None,
                               voucher_max_age: int = 86400) -> dict:
    """Verify a request attestation (specs/04 §4) against the request it came with: an inference
    request's JSON `body`, or a tool call, given as the `tool` name and its `arguments` object.

    Checks signature (RS256 with `public_key_pem`, or HS256 with `hmac_secret`),
    `exp`/`iat` with leeway, the token lifetime (at most `max_token_age` seconds), `aud` when an
    audience list is given, `sub` when the registered agent id is given, that `jti` is present,
    and the binding (step 5): `prompt_sha256` for a body, or for a tool call an `mcp[]` item with
    that `tool` and `args_sha256 = canonical_sha256(arguments)`. An attested `block` is refused:
    in `checks[]`, and for a tool call in the `mcp[]` items that cover it (step 6). With
    `launchers` ({id: hex}), a sandbox claim (`env.sandbox`) is checked as well (step 7,
    specs/05 §2): its voucher, that the voucher's agent is `sub`, and the sandbox proof when the
    voucher has a sandbox key. RSA keys under 2048 bits are refused. Single-use `jti` needs state
    and is left to the caller.
    """
    if (tool is None) == (body is None):
        raise VerifyError("give either the request body or the tool call (tool and arguments)")
    now = int(time.time()) if now is None else now
    header, claims, sig, signing_input = _jwt_parts(token)
    typ = header.get("typ")
    if typ is not None and str(typ).lower() not in ("jwt", ATTESTATION_TYP):
        raise VerifyError(f"token type {typ!r} is not a request attestation")
    alg = header.get("alg")
    if alg == "RS256" and public_key_pem:
        key = serialization.load_pem_public_key(public_key_pem.encode())
        if not isinstance(key, rsa.RSAPublicKey):
            raise VerifyError("RS256 needs an RSA public key")
        if key.key_size < 2048:
            raise VerifyError(f"RSA key of {key.key_size} bits is below the 2048-bit minimum")
        try:
            key.verify(sig, signing_input, padding.PKCS1v15(), hashes.SHA256())
        except InvalidSignature:
            raise VerifyError("attestation signature invalid") from None
    elif alg == "HS256" and hmac_secret:
        want = hmac.new(hmac_secret.encode(), signing_input, hashlib.sha256).digest()
        if not hmac.compare_digest(want, sig):
            raise VerifyError("attestation signature invalid")
    else:
        raise VerifyError(f"no key for alg {alg!r}")
    exp, iat = claims.get("exp"), claims.get("iat")
    if not isinstance(exp, int) or now > exp + leeway:
        raise VerifyError("attestation expired or without exp")
    if isinstance(iat, int) and iat > now + leeway:
        raise VerifyError("attestation iat is in the future")
    if not isinstance(iat, int):
        raise VerifyError("attestation without iat")
    if max_token_age is not None and exp - iat > max_token_age:
        raise VerifyError("attestation lifetime exceeds the maximum")
    if subject is not None and claims.get("sub") != subject:
        raise VerifyError("attestation sub is not the registered agent")
    if audience:
        aud = claims.get("aud")
        auds = aud if isinstance(aud, list) else [aud]
        if not any(a in audience for a in auds):
            raise VerifyError("attestation aud not accepted")
    if not claims.get("jti"):
        raise VerifyError("attestation without jti")
    if tool is None:
        got = claims.get("prompt_sha256")
        if not isinstance(got, str) or got.lower() != canonical_sha256(body):
            raise VerifyError("attestation prompt_sha256 does not match the body")
    else:
        want = canonical_sha256({} if arguments is None else arguments)
        items = claims.get("mcp")
        covering = [m for m in (items if isinstance(items, list) else [])
                    if isinstance(m, dict) and m.get("tool") == tool
                    and isinstance(m.get("args_sha256"), str) and m["args_sha256"].lower() == want]
        if not covering:
            raise VerifyError(f"attestation mcp[] does not cover tool '{tool}' with these arguments")
        if any(str(m.get("verdict", "")).lower() == "block" for m in covering):
            raise VerifyError(f"the attestation says block for tool '{tool}'")
    for check in claims.get("checks") or []:
        if str(check.get("verdict", "")).lower() == "block":
            raise VerifyError(f"attested check '{check.get('name')}' says block")
    if launchers is not None:
        sb = (claims.get("env") or {}).get("sandbox")
        if sb:
            if not isinstance(sb, dict) or not isinstance(sb.get("voucher"), str):
                raise VerifyError("env.sandbox carries no voucher")
            vb = verify_voucher(sb["voucher"], launchers, voucher_max_age, now)
            if vb.get("agent") != claims.get("sub"):
                raise VerifyError("the voucher was issued for another agent than the attestation's sub")
            verify_sandbox_proof(vb, claims)
    return claims


# ------------------------------------------------------- evidence packs
EVIDENCE_PACK_ISSUED = "evidence_pack_issued"      # the action of a seal's record (specs/13 §2)


def verify_pack(text: str, pinned_pubkey_hex: str, tenant: str | None = None) -> dict:
    """Verify a sealed evidence pack (specs/13 §4) against the pinned instance key: the pack's
    hash without `seal`, the sealing record (hash, signature, action, tenant) and, when the pack
    carries one, its `gateway_posture`, which must be a posture attestation (specs/02 §2) of a
    ledger position no later than the seal. Returns what the seal states."""
    if not pinned_pubkey_hex:
        raise VerifyError("an evidence pack must be checked against a pinned instance key")
    doc = loads_strict(text)
    if not isinstance(doc, dict):
        raise VerifyError("the pack is not a JSON object")
    if "seal" not in doc:
        raise VerifyError("the pack has no seal")
    seal = doc["seal"]
    rec = seal.get("record") if isinstance(seal, dict) else None
    if not isinstance(rec, dict):
        raise VerifyError("the seal has no record")
    if rec.get("action") != EVIDENCE_PACK_ISSUED:
        raise VerifyError(f"the seal's record is not {EVIDENCE_PACK_ISSUED}")
    sha = canonical_sha256({k: v for k, v in doc.items() if k != "seal"})
    claimed = rec.get("pack_sha256")
    if not isinstance(claimed, str) or claimed.lower() != sha:
        raise VerifyError(f"the pack was changed: its SHA-256 is {sha}, the seal names {claimed}")
    h = rec.get("hash")
    if not isinstance(h, str) or record_hash(rec) != h.lower():
        raise VerifyError("the seal's record does not match its hash")
    if not _int(rec.get("seq")):
        raise VerifyError("the seal's record has no seq")
    sig = rec.get("sig")
    if not isinstance(sig, str) or not ed25519_ok(pinned_pubkey_hex, h.encode("ascii"), sig):
        raise VerifyError("the seal's record is not signed by the pinned key")
    sealed_for = rec.get("tenant")
    if not isinstance(sealed_for, str) or not sealed_for:
        raise VerifyError("the seal's record names no tenant")
    if tenant is not None and sealed_for != tenant:
        raise VerifyError(f"the pack was sealed for tenant {sealed_for}, not {tenant}")
    posture = doc.get("gateway_posture")
    pbody = None
    if posture is not None:
        try:
            pbody = verify_posture(posture, pinned_pubkey_hex)
        except VerifyError as e:
            raise VerifyError(f"gateway_posture: {e}") from None
        nxt = pbody["ledger"].get("next_seq") if isinstance(pbody["ledger"], dict) else None
        if not _int(nxt):
            raise VerifyError("gateway_posture: the posture names no ledger.next_seq")
        if nxt > rec["seq"]:
            raise VerifyError(f"gateway_posture: the posture is of a later ledger position (next_seq {nxt}) "
                              f"than the seal (seq {rec['seq']})")
        if _int(pbody.get("ts")) and _int(rec.get("ts")) and pbody["ts"] > rec["ts"]:
            raise VerifyError("gateway_posture: the posture was signed after the seal")
    return {"tenant": sealed_for, "seq": rec["seq"], "tseq": rec.get("tseq"), "ts": rec.get("ts"),
            "hash": h.lower(), "pack_sha256": sha, "posture": pbody}


def check_pack_ledger(info: dict, lines, pubkey_hex: str, allow_gaps: bool = False,
                      rotations=None) -> list:
    """specs/13 §4 step 7: the seal's record in its place in a ledger (full, a slice, or the
    tenant's own records), and a posture in the pack bound to the same ledger (specs/02 §2 steps 4
    to 6). A ledger whose every record carries the seal's tenant is that tenant's own chain and is
    verified in tenant mode (specs/01 §5); any other is a ledger or a slice. Returns notes; raises
    VerifyError when a check fails."""
    lines = [ln for ln in lines if ln.strip()]
    if not lines:
        raise VerifyError("the ledger is empty")
    recs = [loads_strict(ln) for ln in lines]
    tenant = info["tenant"] if all(str(r.get("tenant", "")) == info["tenant"] for r in recs) else None
    led = verify_ledger(lines, pubkey_hex, allow_gaps, tenant, rotations)
    if not led.ok:
        raise VerifyError(f"ledger does not verify: {led.error}")
    by_seq = {r["seq"]: r for r in recs}
    seq = info["seq"]
    if seq not in by_seq:
        if seq > max(by_seq):
            raise VerifyError(f"the ledger ends at seq {max(by_seq)}, before the seal's record (seq {seq})")
        raise VerifyError(f"the seal's record (seq {seq}) is not in this ledger")
    if str(by_seq[seq].get("hash", "")).lower() != info["hash"]:
        raise VerifyError(f"the record at seq {seq} is not the seal's record")
    notes = []
    if info.get("posture") is not None:
        notes = check_posture_ledger(info["posture"], lines, pubkey_hex, rotations,
                                     allow_gaps=allow_gaps or tenant is not None)
    return notes


# ------------------------------------------------------------ SMCP v3
def smcp_keys(secret_key: str, kdf_salt: str = "") -> tuple[bytes, bytes]:
    """(cipher_key, mac_key) of the SMCP v3 key schedule (specs/08 §2)."""
    salt = kdf_salt.encode() if kdf_salt else b"malgra-tunnel-v3"
    master = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt,
                        iterations=600_000).derive(secret_key.encode())

    def expand(info: bytes) -> bytes:
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(master)

    return expand(b"malgra-tunnel-v3-cipher"), expand(b"malgra-tunnel-v3-mac")


def smcp_signature(mac_key: bytes, msg_id: str, msg_type: str, timestamp: int, payload) -> str:
    """Envelope signature (specs/08 §4)."""
    msg = f"{msg_id}{msg_type}{int(timestamp)}.0{canonical(payload)}".encode("utf-8")
    return hmac.new(mac_key, msg, hashlib.sha256).hexdigest()


# ------------------------------------------------------------------ CLI
def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except OSError as e:
        print(f"cannot read {path}: {e}", file=sys.stderr)
        sys.exit(2)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("ledger", help="verify a ledger file or a tenant slice")
    p.add_argument("file")
    p.add_argument("--pubkey", help="instance public key (hex); omit to check the chain only")
    p.add_argument("--allow-gaps", action="store_true", help="the file is a filtered slice")
    p.add_argument("--tenant", help="the file is all of this tenant's records: check its own chain for gaps")
    p.add_argument("--rotations", help="the gateway's key rotation records (GET /v1/instance-keys), for a slice")

    p = sub.add_parser("audit", help="check a ledger against receipts that pin its head (specs/03 §4)")
    p.add_argument("file")
    p.add_argument("--receipts", required=True, help="a file with one receipt per line")
    p.add_argument("--pubkey", required=True)
    p.add_argument("--allow-gaps", action="store_true", help="the ledger file is a filtered slice")
    p.add_argument("--tenant", help="the ledger file is all of this tenant's records (specs/01 §5.3)")
    p.add_argument("--rotations", help="the gateway's key rotation records (GET /v1/instance-keys), for a slice")

    p = sub.add_parser("witnessed", help="check a ledger against cosigned checkpoints (specs/14, OAA 1.1)")
    p.add_argument("file")
    p.add_argument("--cosignatures", required=True, help="cosignature documents: a JSON array or one per line")
    p.add_argument("--pubkey", required=True)
    p.add_argument("--witness", action="append", required=True, metavar="NAME=HEX",
                   help="a witness you trust, by name and public key; repeat for several")
    p.add_argument("--log", help="the ledger's log name, when the file holds cosignatures of several")
    p.add_argument("--allow-gaps", action="store_true", help="the ledger file is a filtered slice")
    p.add_argument("--tenant", help="the ledger file is all of this tenant's records (specs/01 §5.3)")
    p.add_argument("--rotations", help="the gateway's key rotation records (GET /v1/instance-keys), for a slice")

    p = sub.add_parser("tree", help="check a full ledger against tree checkpoints (specs/16, OAA 1.3)")
    p.add_argument("file")
    p.add_argument("--pubkey", required=True)
    p.add_argument("--checkpoints", help="signed checkpoints (GET /v1/tree/checkpoint), one or several; "
                                         "without it, print the ledger's own tree size and root")
    p.add_argument("--witness", action="append", metavar="NAME=HEX | VKEY",
                   help="a witness you trust, by name and public key or as a verifier key; repeat for several")
    p.add_argument("--need", type=int, default=0, help="witnesses that must have cosigned the latest checkpoint")
    p.add_argument("--log", help="the ledger's log name, when the file holds checkpoints of several")
    p.add_argument("--rotations", help="the gateway's key rotation records (GET /v1/instance-keys)")

    p = sub.add_parser("inclusion", help="check that a record is in a checkpoint's tree, without the ledger "
                                         "(specs/16 §5)")
    p.add_argument("file", help="the inclusion proof (GET /v1/tree/inclusion)")
    p.add_argument("--checkpoint", required=True, help="the signed checkpoint the proof is for")
    p.add_argument("--pubkey", required=True)
    p.add_argument("--receipt", help="a receipt: the proof must be of the head it pins")
    p.add_argument("--record", help="a decision record (JSON file): the proof must be of it")
    p.add_argument("--witness", action="append", metavar="NAME=HEX | VKEY")
    p.add_argument("--need", type=int, default=0, help="witnesses that must have cosigned the checkpoint")
    p.add_argument("--rotations", help="the gateway's key rotation records (GET /v1/instance-keys)")

    p = sub.add_parser("consistency", help="check that a later checkpoint only added records to an earlier one "
                                           "(specs/16 §5)")
    p.add_argument("file", help="the consistency proof (GET /v1/tree/consistency)")
    p.add_argument("--old", required=True, help="the earlier signed checkpoint")
    p.add_argument("--new", required=True, help="the later signed checkpoint")
    p.add_argument("--pubkey", required=True)
    p.add_argument("--witness", action="append", metavar="NAME=HEX | VKEY")
    p.add_argument("--need", type=int, default=0, help="witnesses that must have cosigned each checkpoint")
    p.add_argument("--rotations", help="the gateway's key rotation records (GET /v1/instance-keys)")

    p = sub.add_parser("vkey", help="print the verifier key a C2SP witness is configured with (specs/16 §3)")
    p.add_argument("name", help="the ledger's log name, or a witness's name")
    p.add_argument("pubkey", help="its ed25519 public key (hex)")
    p.add_argument("--witness", action="store_true", help="the key is a witness's (cosignature key, type 04)")

    p = sub.add_parser("cose", help="verify a receipt or record in a COSE envelope (specs/17, OAA 1.3)")
    p.add_argument("file", help="the COSE_Sign1, as bytes or as base64url text")
    p.add_argument("--pubkey", required=True)
    p.add_argument("--log", help="the log name the envelope must be issued by")
    p.add_argument("--rotations", help="the gateway's key rotation records (GET /v1/instance-keys)")
    p.add_argument("--request", help="a receipt: the JSON file of the request it must be for")
    p.add_argument("--policy", help="a receipt: the policy document its policy_hash must name (GET /v1/governance)")
    p.add_argument("--sent", help="a receipt: the bytes sent to the provider, for sent_sha256")

    p = sub.add_parser("keys", help="follow a gateway's key rotations from the key you pinned (specs/01 §7)")
    p.add_argument("file", help="the document of GET /v1/instance-keys, or rotation records one per line")
    p.add_argument("--pubkey", help="the instance key you pinned")
    p.add_argument("--operator", help="the operator's published keys (/.well-known/oaa-instance-keys.json, "
                                      "specs/01 §1): pin from it and check the gateway's document against it")
    p.add_argument("--instance", help="the instance id, when the document lists several")

    p = sub.add_parser("receipt", help="verify a receipt (the OAA-Receipt header's value)")
    p.add_argument("receipt")
    p.add_argument("--pubkey", required=True)
    p.add_argument("--request", help="the request body you sent (JSON): check request_sha256")
    p.add_argument("--policy", help="your policy document (JSON): check policy_hash (OAA 1.2)")
    p.add_argument("--sent", help="the bytes sent to the provider: check sent_sha256 (OAA 1.2)")

    p = sub.add_parser("attestation", help="verify a posture attestation document")
    p.add_argument("file")
    p.add_argument("--pubkey", required=True, help="the pinned instance key")
    p.add_argument("--ledger", help="the ledger: check the binding and the config_hash against it (specs/02 §2)")
    p.add_argument("--rotations", help="the gateway's key rotation records, for --ledger")
    p.add_argument("--binary", help="the binary you trust (published or rebuilt): check build.sha256 (OAA 1.2)")

    p = sub.add_parser("statement", help="verify a governance statement for a caller (specs/02 §5)")
    p.add_argument("file")
    p.add_argument("--pubkey", required=True, help="the pinned instance key")
    p.add_argument("--now", type=int, help="check that the statement is recent at this time")
    p.add_argument("--receipt", action="append", default=[],
                   help="OAA 1.5: a receipt of the same caller, checked against the policy the statement names")

    p = sub.add_parser("voucher", help="verify an sbx1 sandbox voucher")
    p.add_argument("voucher")
    p.add_argument("--launcher", action="append", required=True, metavar="ID=HEX")
    p.add_argument("--max-age", type=int, default=86400)
    p.add_argument("--now", type=int)

    p = sub.add_parser("request-attestation",
                       help="verify a request attestation against its body or its tool call (specs/04 §4)")
    p.add_argument("token")
    p.add_argument("--key", help="agent public key (PEM file) for RS256")
    p.add_argument("--hmac-secret", help="shared secret for HS256")
    p.add_argument("--body", help="an inference request: the JSON request body (file)")
    p.add_argument("--tool", help="a tool call: the tool name as the gateway exposes it")
    p.add_argument("--args", help="with --tool: the call's arguments object (JSON file)")
    p.add_argument("--aud", action="append")
    p.add_argument("--sub", help="the registered agent id the token's sub must equal")
    p.add_argument("--launcher", action="append", metavar="ID=HEX",
                   help="a registered launcher: check the sandbox voucher and proof the attestation carries")
    p.add_argument("--now", type=int)

    p = sub.add_parser("pack", help="verify a sealed evidence pack (specs/13)")
    p.add_argument("file")
    p.add_argument("--pubkey", required=True, help="the pinned instance key, never one taken from the pack")
    p.add_argument("--tenant", help="the tenant the pack must have been sealed for")
    p.add_argument("--ledger", help="a ledger or slice holding the seal's record (and the posture's head)")
    p.add_argument("--allow-gaps", action="store_true", help="with --ledger: the ledger file is a filtered slice")
    p.add_argument("--rotations", help="the gateway's key rotation records, for --ledger")

    a = ap.parse_args(argv)
    try:
        if a.cmd == "ledger":
            extra = load_rotations(_read(a.rotations)) if a.rotations else None
            r = verify_ledger(_read(a.file).splitlines(), a.pubkey, a.allow_gaps, a.tenant, extra)
            if not r.ok:
                print(f"BROKEN after {r.entries} entries: {r.error}")
                return 1
            kind = "slice" if (a.allow_gaps or a.tenant) else "ledger"
            what = "hash chain and signatures" if a.pubkey else "hash chain only (no --pubkey)"
            print(f"OK {kind} verified ({what}): {r.entries} entries | head seq={r.head_seq} hash={r.head_hash}")
            if len(r.keys) > 1:
                print(f"   key history: {len(r.keys)} keys, {len(r.keys) - 1} rotation(s) followed; the pinned key "
                      f"is number {r.keys.index(a.pubkey.lower()) + 1}; current {r.keys[-1]}")
            if r.tenant_range:
                since = " since the deletion" if r.pruned else ""
                print(f"   tenant {a.tenant}: complete{since} from tseq {r.tenant_range[0]} to {r.tenant_range[1]}; "
                      f"compare {r.tenant_range[1]} with tenant_seq in the latest receipt")
            if r.pruned:
                when = time.strftime("%Y-%m-%d", time.gmtime(r.pruned[0]))
                where = f"starts at seq {r.first_seq}, " if r.first_seq else ""
                print(f"   retention: {where}after a deletion recorded on {when} under a period of "
                      f"{r.pruned[1]} days; everything deleted was older than that (specs/12)")
            for note in r.notes:
                print(f"   NOTE {note}")
        elif a.cmd == "audit":
            receipts = [ln.strip() for ln in _read(a.receipts).splitlines() if ln.strip()]
            extra = load_rotations(_read(a.rotations)) if a.rotations else None
            r = audit_receipts(_read(a.file).splitlines(), receipts, a.pubkey, a.allow_gaps, a.tenant, extra)
            for prob in r.problems:
                print(f"PROBLEM {prob}")
            for note in r.notes:
                print(f"   NOTE {note}")
            print(f"{'OK' if r.ok else 'FAILED'}: {r.checked} receipt(s) match the ledger, "
                  + (f"{r.records_checked} count their request's records, " if r.records_checked else "")
                  + f"{r.tenant_checked} match their tenant's chain, "
                  f"{r.skipped} without a pinned head, {r.not_checkable} not checkable in this slice"
                  + (f", {r.before_retained} before the retained ledger" if r.before_retained else "")
                  + (f", {r.lost_in_restore} lost in a recorded restore" if r.lost_in_restore else ""))
            if r.tenant_range:
                print(f"   tenant {a.tenant}: complete from tseq {r.tenant_range[0]} to {r.tenant_range[1]}")
            if not r.ok:
                return 1
        elif a.cmd == "witnessed":
            trusted = {}
            for w in a.witness:
                name, _, key = w.partition("=")
                if not name or not _is_key_hex(key):
                    raise VerifyError(f"--witness wants NAME=<64 hex>, got {w!r}")
                trusted[name] = key.lower()
            extra = load_rotations(_read(a.rotations)) if a.rotations else None
            r = audit_witnessed(_read(a.file).splitlines(), load_cosignatures(_read(a.cosignatures)), a.pubkey,
                                trusted, a.allow_gaps, a.tenant, extra, a.log)
            for prob in r.problems:
                print(f"PROBLEM {prob}")
            print(f"{'OK' if r.ok else 'FAILED'}: {r.checked} cosigned checkpoint(s) match the ledger"
                  + (f", {r.not_checkable} not checkable in this slice" if r.not_checkable else "")
                  + (f", {r.before_retained} before the retained ledger" if r.before_retained else "")
                  + (f"; witnesses: {', '.join(r.witnesses)}" if r.witnesses else ""))
            if r.latest:
                when = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(r.latest[1]))
                print(f"   witnessed up to seq {r.latest[0]}, seen by {when}")
            if not r.ok:
                return 1
        elif a.cmd == "tree":
            extra = load_rotations(_read(a.rotations)) if a.rotations else None
            cps = load_checkpoints(_read(a.checkpoints)) if a.checkpoints else []
            r = audit_tree(_read(a.file).splitlines(), cps, a.pubkey, trusted_witnesses(a.witness), extra,
                           a.log, a.need)
            for prob in r.problems:
                print(f"PROBLEM {prob}")
            if r.root:
                print(f"   tree: {r.size} records, root {r.root}")
            for note in r.notes:
                print(f"   NOTE {note}")
            print(f"{'OK' if r.ok else 'FAILED'}: {r.checked} checkpoint(s) match the ledger's tree"
                  + (f", {r.before_retained} before the retained ledger" if r.before_retained else "")
                  + (f", {r.lost_in_restore} lost in a recorded restore" if r.lost_in_restore else "")
                  + (f"; witnesses: {', '.join(r.witnesses)}" if r.witnesses else ""))
            if r.latest:
                when = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(r.latest[1]))
                print(f"   witnessed up to seq {r.latest[0] - 1} by {', '.join(r.latest[2])}, seen by {when}")
            if not r.ok:
                return 1
        elif a.cmd == "inclusion":
            extra = load_rotations(_read(a.rotations)) if a.rotations else None
            cp, cos = checked_checkpoint(_read(a.checkpoint), a.pubkey, extra, trusted_witnesses(a.witness), a.need)
            want = None
            if a.record:
                rec = loads_strict(_read(a.record))
                if not isinstance(rec, dict) or not isinstance(rec.get("hash"), str) or record_hash(rec) != rec["hash"]:
                    raise VerifyError("the record's hash is not the hash of its body")
                want = rec["hash"]
            info = check_inclusion(loads_strict(_read(a.file)), cp, want)
            if a.record and rec.get("seq") != info["seq"]:
                raise VerifyError("the proof is of another seq than the record's")
            if a.receipt:
                keys, rots, at, _, _ = key_state(a.pubkey, extra)
                (rkey,) = _from_pinned([_receipt_key(a.receipt, keys, rots)], keys, at, "the receipt")
                facts = verify_receipt(a.receipt, rkey)
                if (facts.get("ledger_seq"), facts.get("ledger_hash")) != (info["seq"], info["hash"]):
                    raise VerifyError("the proof is not of the head the receipt pins")
            print(f"OK seq {info['seq']} (hash {info['hash']}) is in the tree of {info['size']} records of "
                  f"{info['log']}" + (", and it is the head the receipt pins" if a.receipt else ""))
            if cos:
                when = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(min(t for _, t in cos)))
                print(f"   that tree was cosigned by {', '.join(sorted({n for n, _ in cos}))}, seen by {when}")
        elif a.cmd == "consistency":
            extra = load_rotations(_read(a.rotations)) if a.rotations else None
            trusted = trusted_witnesses(a.witness)
            old, _ = checked_checkpoint(_read(a.old), a.pubkey, extra, trusted, a.need)
            new, _ = checked_checkpoint(_read(a.new), a.pubkey, extra, trusted, a.need)
            info = check_consistency(loads_strict(_read(a.file)), old, new)
            print(f"OK the tree of {info['new']} records of {info['log']} extends the one of {info['old']}: "
                  "nothing before was changed or removed")
        elif a.cmd == "vkey":
            print(vkey(a.name, a.pubkey, NOTE_COSIGNATURE_ED25519 if a.witness else NOTE_ED25519))
        elif a.cmd == "cose":
            raw = open(a.file, "rb").read()
            if raw[:1] not in (b"\xd2", b"\x84"):
                raw = b64url_decode(raw.decode("ascii").strip())
            extra = load_rotations(_read(a.rotations)) if a.rotations else None
            info = verify_cose(raw, a.pubkey, a.log, extra,
                               loads_strict(_read(a.request)) if a.request else None,
                               loads_strict(_read(a.policy)) if a.policy else None,
                               open(a.sent, "rb").read() if a.sent else None)
            print(json.dumps(info["body"], indent=2, ensure_ascii=False))
            print(f"OK {info['type']} in a COSE envelope, issued by {info['iss']} about {info['sub']}, "
                  f"signed with {info['pubkey']}")
        elif a.cmd == "keys" and a.operator:
            r = check_operator_keys(_read(a.operator), _read(a.file), a.instance)
            print(f"{'OK' if r['status'] == 'agrees' else 'WARN'} {r['status']}: operator publishes {r['pinned']}, "
                  f"gateway uses {r['current']}")
            if r["status"] != "agrees":
                return 1
        elif a.cmd == "keys":
            if not a.pubkey:
                raise VerifyError("give --pubkey (the key you pinned) or --operator (the operator's document)")
            text = _read(a.file)
            # everything in the file must be a rotation or a commitment: a file of something else
            # holds no rotation, and "no rotation" would read as "the pinned key is current"
            keys, rots, at, commits, since = key_state(a.pubkey, load_rotations(text, a.instance), strict=True)
            try:
                doc = loads_strict(text)
                if isinstance(doc, dict) and isinstance(doc.get("instances"), dict):
                    doc = _instance_doc(doc, a.instance)
                stated = doc.get("current")
            except (ValueError, AttributeError):
                stated = None
            if stated is not None and str(stated).lower() != keys[-1]:
                raise VerifyError("the document's current key is not where the rotation records lead")
            honoured, notes = compromise_reports(rots, commits, since)
            for r in rots[at:]:               # rotations before the pinned key say nothing to its holder
                how = " (committed in advance)" if r.old in commits else ""
                if r.old in honoured:
                    how += f" (old key reported compromised; records vouched for through seq {r.vouched})"
                print(f"seq {r.seq}: {r.old} -> {r.new}{how}")
            for note in notes:
                print(f"   NOTE {note}")
            print(f"OK {len(rots) - at} rotation(s) followed from the pinned key; current key {keys[-1]}")
            if keys[-1] in commits:
                print(f"   the current key is committed to a successor with SHA-256 {commits[keys[-1]]}")
        elif a.cmd == "receipt":
            req = loads_strict(_read(a.request)) if a.request else None
            pol = loads_strict(_read(a.policy)) if a.policy else None
            sent = open(a.sent, "rb").read() if a.sent else None
            print(json.dumps(verify_receipt(a.receipt, a.pubkey, req, pol, sent), indent=2, ensure_ascii=False))
        elif a.cmd == "attestation":
            body = verify_posture(loads_strict(_read(a.file)), a.pubkey)
            print(json.dumps(body, indent=2, ensure_ascii=False))
            if a.binary:
                check_posture_build(body, open(a.binary, "rb").read())
                print("OK the posture's build is this binary")
            if a.ledger:
                extra = load_rotations(_read(a.rotations)) if a.rotations else None
                notes = check_posture_ledger(body, _read(a.ledger).splitlines(), a.pubkey, extra)
                print("OK the posture is bound to the ledger and its config_hash is the one the ledger names")
                for note in notes:
                    print(f"   NOTE {note}")
        elif a.cmd == "statement":
            st = verify_statement(loads_strict(_read(a.file)), a.pubkey, a.now)
            print(json.dumps(st, indent=2, ensure_ascii=False))
            print("a private turn " + ("never reaches a frontier model" if keeps_private_turns(st)
                                       else "MAY be forwarded to a frontier model"))
            stated, doc = statement_policy(st)
            if stated:
                print(f"policy {stated}" + (" (the document is given, and is of this hash)" if doc is not None
                                            else " (the hash only)"))
            for r in a.receipt:
                facts = verify_receipt(r, a.pubkey, policy=doc)
                print(f"receipt {facts.get('req') or '(no req)'}: {receipt_against_statement(facts, st)}")
        elif a.cmd == "voucher":
            launchers = dict(item.split("=", 1) for item in a.launcher)
            print(json.dumps(verify_voucher(a.voucher, launchers, a.max_age, a.now), indent=2, ensure_ascii=False))
        elif a.cmd == "request-attestation":
            if (a.body is None) == (a.tool is None) or (a.args is not None and a.tool is None):
                raise VerifyError("give --body for an inference request, or --tool (with --args) for a tool call")
            pem = _read(a.key) if a.key else None
            body = loads_strict(_read(a.body)) if a.body else None
            args = loads_strict(_read(a.args)) if a.args else ({} if a.tool is not None else None)
            launchers = dict(item.split("=", 1) for item in a.launcher) if a.launcher else None
            claims = verify_request_attestation(a.token, body, public_key_pem=pem, hmac_secret=a.hmac_secret,
                                                audience=a.aud, now=a.now, subject=a.sub, tool=a.tool,
                                                arguments=args, launchers=launchers)
            print(json.dumps(claims, indent=2, ensure_ascii=False))
            if launchers is not None and (claims.get("env") or {}).get("sandbox"):
                print("OK the sandbox voucher verifies for this agent"
                      + (", and the sandbox proof binds this request" if "proof" in claims["env"]["sandbox"] else ""))
        elif a.cmd == "pack":
            info = verify_pack(_read(a.file), a.pubkey, a.tenant)
            when = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(info["ts"])) if _int(info["ts"]) else "?"
            tseq = "-" if info["tseq"] is None else info["tseq"]
            print(f"OK evidence pack sealed for tenant {info['tenant']} at ledger seq {info['seq']} "
                  f"(tenant seq {tseq}), {when}; sha256 {info['pack_sha256']}")
            if info["posture"] is not None:
                led = info["posture"].get("ledger") or {}
                print(f"   gateway posture: version {info['posture'].get('version')}, signed at ts "
                      f"{info['posture'].get('ts')}, ledger next_seq {led.get('next_seq')}, "
                      f"config_hash {info['posture'].get('config_hash')}")
            if a.ledger:
                extra = load_rotations(_read(a.rotations)) if a.rotations else None
                notes = check_pack_ledger(info, _read(a.ledger).splitlines(), a.pubkey, a.allow_gaps, extra)
                print(f"OK the seal's record is in the ledger at seq {info['seq']}"
                      + (", and the posture is bound to the same ledger" if info["posture"] is not None else ""))
                for note in notes:
                    print(f"   NOTE {note}")
            print("   The seal shows the pack is unchanged since it was issued, and when. "
                  "What the pack says is its issuer's.")
    except VerifyError as e:
        print(f"FAILED: {e}")
        return 1
    except (ValueError, KeyError, TypeError, AttributeError) as e:      # malformed input
        print(f"FAILED: malformed input ({type(e).__name__}: {e})")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
