#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kevin Keller
"""Offline verifier for Open Agent Attestation (OAA): decision records, receipts, posture attestations,
sandbox vouchers, request attestations and evidence packs.

Implements the verification procedures of the OAA specifications
(../specs) and nothing else: no network access, no gateway code. The only
dependency is `cryptography`.

    python oaa_verify.py ledger audit.jsonl --pubkey <hex> [--allow-gaps | --tenant <id>] [--rotations keys.json]
    python oaa_verify.py receipt '<v1.…>' --pubkey <hex>
    python oaa_verify.py audit audit.jsonl --receipts receipts.txt --pubkey <hex> [--tenant <id>]
    python oaa_verify.py attestation attestation.json --pubkey <hex> [--ledger audit.jsonl]
    python oaa_verify.py voucher '<sbx1.…>' --launcher <id>=<hex> [--now <unix>]
    python oaa_verify.py request-attestation '<jwt>' --key agent.pub.pem --body body.json \
        [--aud <audience>] [--launcher <id>=<hex>] [--now <unix>]
    python oaa_verify.py request-attestation '<jwt>' --key agent.pub.pem --tool <name> --args args.json
    python oaa_verify.py pack pack.json --pubkey <hex> [--tenant <id>] [--ledger audit.jsonl]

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


def record_hash(rec: dict) -> str:
    """The hash a record must carry: SHA-256 over its canonical form without `hash`/`sig`."""
    return canonical_sha256({k: v for k, v in rec.items() if k not in ("hash", "sig")})


# ------------------------------------------------------------ key rotation
KEY_ROTATED = "key_rotated"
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


def _is_key_hex(s) -> bool:
    return isinstance(s, str) and len(s) == 64 and all(c in "0123456789abcdefABCDEF" for c in s)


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
    return Rotation(seq, old, new)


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
    if pinned not in keys:
        raise VerifyError("the pinned key is not in this ledger's key history")
    return keys, rots, keys.index(pinned)


def load_rotations(text: str) -> list:
    """Rotation records from a file: the document of `GET /v1/instance-keys`, a JSON array, or
    one record per line."""
    try:
        doc = loads_strict(text)
    except ValueError:
        doc = None
    if isinstance(doc, dict) and "rotations" in doc:
        return list(doc["rotations"] or [])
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
                raise VerifyError("the operator lists several instances: name one (--instance)")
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
    if gw_current == op_current:
        return {"pinned": op_current, "current": gw_current, "status": "agrees", "next": nxt or None}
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
    if pubkey_hex is not None:
        found = []
        candidates = list(rotations or [])
        for line in lines:
            if KEY_ROTATED in line:
                try:
                    candidates.append(loads_strict(line))
                except ValueError:
                    pass                      # reported by the main pass
        try:
            for rec in candidates:
                if isinstance(rec, dict) and rec.get("action") == KEY_ROTATED:
                    found.append(rotation_of(rec))
            keys, rots, pinned_at = key_history(pubkey_hex, found)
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
        if action in (LEDGER_PRUNED, LEDGER_RESTORED) and rec.get("tenant") is not None:
            return fail(f"seq {seq}: a {action} record names a tenant")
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
    tenant_range = None
    notes: list = []
    pruned = None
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
                        keys=keys, first_seq=first_rec["seq"], pruned=pruned, notes=notes)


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
def verify_receipt(receipt: str, pubkey_hex: str, request=None) -> dict:
    """Verify an `X-Malgra-Receipt` (specs/03); return its facts."""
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
    for i, receipt in enumerate(receipts, 1):
        try:
            facts = verify_receipt(receipt, _receipt_key(receipt, led.keys or [pubkey_hex], rots))
        except VerifyError as e:
            rep.problems.append(f"receipt {i}: {e}")
            continue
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
    return body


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
    return body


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
    """A guard's check of the gateway's signature on a request (specs/11 §7)."""
    h = {k.lower(): v for k, v in headers.items()}
    ts, nonce, sig = h.get("x-malgra-request-ts"), h.get("x-malgra-request-nonce"), h.get("x-malgra-request-sig")
    if not (ts and nonce and sig):
        raise VerifyError("the request is not signed by the gateway")
    if abs(now - int(ts)) > window:
        raise VerifyError("the gateway's signature is not recent")
    msg = guard_request_message(path, h.get("x-malgra-tenant", ""), ts, nonce, body)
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

    p = sub.add_parser("keys", help="follow a gateway's key rotations from the key you pinned (specs/01 §7)")
    p.add_argument("file", help="the document of GET /v1/instance-keys, or rotation records one per line")
    p.add_argument("--pubkey", help="the instance key you pinned")
    p.add_argument("--operator", help="the operator's published keys (/.well-known/oaa-instance-keys.json, "
                                      "specs/01 §1): pin from it and check the gateway's document against it")
    p.add_argument("--instance", help="with --operator: the instance id, when the operator lists several")

    p = sub.add_parser("receipt", help="verify an X-Malgra-Receipt value")
    p.add_argument("receipt")
    p.add_argument("--pubkey", required=True)

    p = sub.add_parser("attestation", help="verify a posture attestation document")
    p.add_argument("file")
    p.add_argument("--pubkey", required=True, help="the pinned instance key")
    p.add_argument("--ledger", help="the ledger: check the binding and the config_hash against it (specs/02 §2)")
    p.add_argument("--rotations", help="the gateway's key rotation records, for --ledger")

    p = sub.add_parser("statement", help="verify a governance statement for a caller (specs/02 §5)")
    p.add_argument("file")
    p.add_argument("--pubkey", required=True, help="the pinned instance key")
    p.add_argument("--now", type=int, help="check that the statement is recent at this time")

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
            keys, rots, at = key_history(a.pubkey, [rotation_of(r) for r in load_rotations(text)])
            try:
                stated = loads_strict(text).get("current")
            except (ValueError, AttributeError):
                stated = None
            if stated is not None and str(stated).lower() != keys[-1]:
                raise VerifyError("the document's current key is not where the rotation records lead")
            for r in rots[at:]:               # rotations before the pinned key say nothing to its holder
                print(f"seq {r.seq}: {r.old} -> {r.new}")
            print(f"OK {len(rots) - at} rotation(s) followed from the pinned key; current key {keys[-1]}")
        elif a.cmd == "receipt":
            print(json.dumps(verify_receipt(a.receipt, a.pubkey), indent=2, ensure_ascii=False))
        elif a.cmd == "attestation":
            body = verify_posture(loads_strict(_read(a.file)), a.pubkey)
            print(json.dumps(body, indent=2, ensure_ascii=False))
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
