"""Checking a gateway from the agent's side (OAA specs 01, 02, 03 §4 and 12).

An agent that keeps the receipts it is given can later check the gateway's own record against
them: the ledger must verify as a chain, and it must contain, unchanged, the head each receipt
pinned. A ledger that was rewritten, re-signed or cut short after a receipt was issued fails here
even though it verifies on its own.

The checks themselves are not implemented here. They are OAA's reference verifier,
`oaa_verify.py` in this directory, an unchanged copy of `verifier/oaa_verify.py` from the OAA
repository (Apache-2.0, LICENSES/Apache-2.0.txt). Refreshing it is a plain copy; `tests/test_oaa_verifier.py`
runs the copy against the vectors in `tests/data/oaa`. This module adds what is Wolfgang's own:

- the local receipt log (`~/.wolfgang/receipts.jsonl`): `record_receipt` / `kept_receipts`;
- wrappers that report a malformed file as a failed check instead of raising.

From the verifier:

- `verify_ledger`         a ledger, a slice or one tenant's slice: hash chain, signatures, tenant
                          chains (01 §5.3), `prev_ts` (01 §5.1), restores (01 §3.1), recorded
                          deletions (12), key rotations (01 §7)
- `audit_receipts`        a ledger against kept receipts (03 §4, 12 §5.3, 01 §5.4), and the
                          records each receipt counts (14 §1, OAA 1.1)
- `receipt_records_problems`  what a receipt's own `records` count says without a ledger (14 §1)
- `verify_posture`        a posture attestation against the pinned instance key (02)
- `check_posture_ledger`  a verified posture against the ledger (02 §2 steps 4 to 6)
- `rotation_of` / `key_history` / `key_state` / `load_rotations`  a gateway's key rotations and
                          the commitments its keys made to their successors (01 §7, §7.4)
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from . import oaa_verify as _oaa

# A failed check. The verifier's own exception, so callers catch one type.
AuditError = _oaa.VerifyError
VerifyError = _oaa.VerifyError

GENESIS_PREV = _oaa.GENESIS_PREV
KEY_ROTATED = _oaa.KEY_ROTATED
KEY_COMMITTED = _oaa.KEY_COMMITTED
COMMITMENT_STATED = _oaa.COMMITMENT_STATED
LedgerReport = _oaa.LedgerReport
AuditReport = _oaa.AuditReport
Rotation = _oaa.Rotation

record_hash = _oaa.record_hash
rotation_of = _oaa.rotation_of
key_history = _oaa.key_history
key_state = _oaa.key_state
key_commitment = _oaa.key_commitment
verify_posture = _oaa.verify_posture
verify_receipt = _oaa.verify_receipt
receipt_records_problems = _oaa.receipt_records_problems
_ed25519_ok = _oaa.ed25519_ok


def load_rotations(text: str) -> list:
    """Rotation records from the document of `GET /v1/instance-keys`, a JSON array, or one per line."""
    try:
        return _oaa.load_rotations(text)
    except ValueError as e:                     # not JSON at all
        raise AuditError(f"no rotation records: {e}") from None


def verify_ledger(lines, pubkey_hex: str | None = None, allow_gaps: bool = False,
                  tenant: str | None = None, rotations=None) -> LedgerReport:
    """`oaa_verify.verify_ledger`; a record the verifier cannot even read is a failed check."""
    try:
        return _oaa.verify_ledger(list(lines), pubkey_hex, allow_gaps, tenant, rotations)
    except (VerifyError, ValueError, TypeError, KeyError, AttributeError) as e:
        return LedgerReport(False, 0, error=f"the ledger cannot be read: {e}")


def audit_receipts(lines, receipts, pubkey_hex: str, allow_gaps: bool = False,
                   tenant: str | None = None, rotations=None) -> AuditReport:
    """`oaa_verify.audit_receipts`; a record the verifier cannot even read is a failed check."""
    lines = list(lines)
    led = verify_ledger(lines, pubkey_hex, allow_gaps, tenant, rotations)
    if not led.ok:
        return AuditReport(False, problems=[f"ledger does not verify: {led.error}"])
    try:
        return _oaa.audit_receipts(lines, list(receipts), pubkey_hex, allow_gaps, tenant, rotations)
    except (VerifyError, ValueError, TypeError, KeyError, AttributeError) as e:
        return AuditReport(False, problems=[f"the receipts cannot be read: {e}"])


def check_posture_ledger(body: dict, lines, pubkey_hex: str | None = None, rotations=None,
                         allow_gaps: bool = False) -> list:
    """`oaa_verify.check_posture_ledger`: notes, or AuditError when a step fails."""
    try:
        return _oaa.check_posture_ledger(body, list(lines), pubkey_hex, rotations, allow_gaps)
    except (ValueError, TypeError, KeyError, AttributeError) as e:
        raise AuditError(f"the ledger cannot be read: {e}") from None


# --- the local receipt log ------------------------------------------------------------------

def receipts_path() -> Path:
    try:
        from wolfgang import app                      # WOLFGANG_HOME respects $WOLFGANG_HOME (and the tests' temp dir)
        home = Path(app.WOLFGANG_HOME)
    except Exception:
        home = Path(os.environ.get("WOLFGANG_HOME", "~/.wolfgang")).expanduser()
    return home / "receipts.jsonl"


def record_receipt(receipt: str, host: str, path: Path | None = None) -> None:
    """Keep a verified receipt: one JSON line with the gateway's host and the receipt itself.
    Receipts hold no request or response content."""
    path = path or receipts_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.write(json.dumps({"host": host, "receipt": receipt}) + "\n")


def kept_receipts(host: str | None = None, path: Path | None = None) -> list[str]:
    path = path or receipts_path()
    if not path.is_file():
        return []
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if host is None or rec.get("host") == host:
                out.append(rec.get("receipt") or "")
    return [r for r in out if r]
