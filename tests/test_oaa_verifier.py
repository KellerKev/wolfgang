"""The vendored OAA reference verifier (wolfgang/plugins/malgra/oaa_verify.py) against the OAA vectors.

`wolfgang/plugins/malgra/oaa_verify.py` and `tests/data/oaa/` are unchanged copies of OAA's
`verifier/oaa_verify.py` and `vectors/`. Wolfgang's ledger, receipt and posture audit
(wolfgang/plugins/malgra/audit.py) delegates to the verifier, so these tests are what makes the
claim "the audit implements OAA" checkable (the copies are of OAA 1.4.0): every ledger,
tenant-chain, key-rotation, key-commitment, retention and receipt-audit case in the vectors is run
here, with the record counts of OAA 1.1 (witness/expected.json `records`) and the receipt fields
of OAA 1.2 and 1.4, driven by the vectors' own files. New cases in a refreshed copy are picked up
without editing this file.

Refresh both with `pixi run oaa-sync <OAA checkout>`. With `OAA_DIR=<OAA checkout>` set,
`test_copies_match_the_oaa_checkout` also fails when the copies differ from that checkout.
"""
import json
import os
from pathlib import Path

import pytest

from wolfgang.plugins.malgra import audit
from wolfgang.plugins.malgra import oaa_verify as mv

ROOT = Path(__file__).resolve().parents[1]
VEC = ROOT / "tests" / "data" / "oaa"
VENDORED = ROOT / "wolfgang" / "plugins" / "malgra" / "oaa_verify.py"


def load(name):
    return json.loads((VEC / name).read_text(encoding="utf-8"))


def lines(*parts):
    return VEC.joinpath(*parts).read_text(encoding="utf-8").splitlines()


def _cases(name, key):
    try:
        return list(load(name).get(key, {}).items())
    except FileNotFoundError:
        return []


# --- the copies are copies ---------------------------------------------------------------------

def test_the_verifier_is_the_oaa_file_and_the_audit_uses_it():
    head = VENDORED.read_text(encoding="utf-8").splitlines()[:3]
    assert head[1] == "# SPDX-License-Identifier: Apache-2.0"
    assert audit.verify_posture is mv.verify_posture and audit.rotation_of is mv.rotation_of
    assert audit.AuditError is mv.VerifyError


@pytest.mark.skipif(not os.environ.get("OAA_DIR"), reason="set OAA_DIR to an OAA checkout to compare")
def test_copies_match_the_oaa_checkout():
    src = Path(os.environ["OAA_DIR"]).expanduser()
    assert (src / "verifier" / "oaa_verify.py").read_bytes() == VENDORED.read_bytes(), \
        "wolfgang/plugins/malgra/oaa_verify.py differs from OAA: run pixi run oaa-sync"
    theirs = {p.relative_to(src / "vectors") for p in (src / "vectors").rglob("*")
              if p.is_file() and p.name != "make_vectors.py" and "__pycache__" not in p.parts}
    ours = {p.relative_to(VEC) for p in VEC.rglob("*") if p.is_file() and "__pycache__" not in p.parts}
    assert theirs == ours, f"vector files differ: {sorted(map(str, theirs ^ ours))}"
    for rel in theirs:
        assert (src / "vectors" / rel).read_bytes() == (VEC / rel).read_bytes(), f"{rel} differs"


# --- ledgers (specs/01 §5) ---------------------------------------------------------------------

@pytest.mark.parametrize("case,expect", _cases("ledger/expected.json", "cases"))
def test_ledger_cases(case, expect):
    pub = load("ledger/expected.json")["instance_pubkey"]
    r = mv.verify_ledger(lines("ledger", case.split(" ")[0]), pub, allow_gaps=expect["mode"] == "slice")
    assert r.ok is expect["ok"], r.error
    if expect["ok"]:
        assert r.entries == expect["entries"]
        if "head_hash" in expect:
            assert (r.head_seq, r.head_hash) == (expect["head_seq"], expect["head_hash"])
    else:
        assert f"seq {expect['error_at_seq']}" in r.error
        if "error" in expect:
            assert expect["error"] in r.error


@pytest.mark.parametrize("case,expect", _cases("receipt-audit.json", "cases"))
def test_receipt_audit_cases(case, expect):
    v = load("receipt-audit.json")
    r = mv.audit_receipts(lines(case), v["receipts"], v["instance_pubkey"], allow_gaps=expect["mode"] == "slice")
    assert r.ok is expect["ok"], r.problems
    if expect.get("ledger_fails"):
        return
    assert r.checked == expect["checked"] and r.not_checkable == expect.get("not_checkable", 0)
    assert sorted(int(p.split(":")[0].split()[1]) for p in r.problems) == expect.get("problem_receipts", [])


# --- tenant chains (specs/01 §5.3) -------------------------------------------------------------

@pytest.mark.parametrize("case,expect", _cases("tenant-chain/expected.json", "ledger_cases"))
def test_tenant_chain_ledger_cases(case, expect):
    v = load("tenant-chain/expected.json")
    mode = expect["mode"]
    r = mv.verify_ledger(lines("tenant-chain", case.split(" ")[0]), v["instance_pubkey"],
                         allow_gaps=mode != "full", tenant=v["tenant"] if mode == "tenant" else None)
    assert r.ok is expect["ok"], r.error
    if expect["ok"]:
        assert r.entries == expect["entries"]
        if "tenant_range" in expect:
            assert list(r.tenant_range) == expect["tenant_range"]
    else:
        assert expect["error"] in r.error


@pytest.mark.parametrize("case,expect", _cases("tenant-chain/expected.json", "audit_cases"))
def test_tenant_head_audit_cases(case, expect):
    v = load("tenant-chain/expected.json")
    mode = expect["mode"]
    r = mv.audit_receipts(lines("tenant-chain", case.split(" ")[0]), v["receipts"], v["instance_pubkey"],
                          allow_gaps=mode != "full", tenant=v["tenant"] if mode == "tenant" else None)
    assert r.ok is expect["ok"], r.problems
    if expect.get("ledger_fails"):
        assert r.problems[0].startswith("ledger does not verify")
        return
    assert r.tenant_checked == expect["tenant_checked"]
    if "checked" in expect:
        assert r.checked == expect["checked"]
    if "problem" in expect:
        assert any(expect["problem"] in p for p in r.problems), r.problems


# --- key rotation (specs/01 §7) ----------------------------------------------------------------

def _rotations(expect):
    return load("key-rotation/instance-keys.json")["rotations"] if expect.get("rotations") else None


@pytest.mark.parametrize("case,expect", _cases("key-rotation/expected.json", "ledger_cases"))
def test_key_rotation_ledger_cases(case, expect):
    v = load("key-rotation/expected.json")
    mode = expect["mode"]
    r = mv.verify_ledger(lines("key-rotation", case.split(" ")[0]), v["keys"][expect["pin"]],
                         allow_gaps=mode != "full", tenant=v["tenant"] if mode == "tenant" else None,
                         rotations=_rotations(expect))
    assert r.ok is expect["ok"], r.error
    if expect["ok"]:
        assert r.entries == expect["entries"]
        if "keys" in expect:
            assert len(r.keys) == expect["keys"]
        if "tenant_range" in expect:
            assert list(r.tenant_range) == expect["tenant_range"]
    else:
        assert expect["error"] in r.error


@pytest.mark.parametrize("case,expect", _cases("key-rotation/expected.json", "audit_cases"))
def test_key_rotation_audit_cases(case, expect):
    v = load("key-rotation/expected.json")
    mode = expect["mode"]
    r = mv.audit_receipts(lines("key-rotation", case.split(" ")[0]), v["receipts"], v["keys"][expect["pin"]],
                          allow_gaps=mode != "full", tenant=v["tenant"] if mode == "tenant" else None,
                          rotations=_rotations(expect))
    assert r.ok is expect["ok"], r.problems
    assert r.tenant_checked == expect["tenant_checked"]
    if "checked" in expect:
        assert r.checked == expect["checked"]


# --- retention, restores and prev_ts (specs/12, specs/01 §3.1, §5.1) ----------------------------

def _ret_rotations():
    return mv.load_rotations((VEC / "retention" / "rotated-instance-keys.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("case,expect", _cases("retention/expected.json", "ledger_cases"))
def test_retention_ledger_cases(case, expect):
    v = load("retention/expected.json")
    r = mv.verify_ledger(lines("retention", case.split(" ")[0]), v["instance_pubkey"],
                         allow_gaps=expect["mode"] == "slice", tenant=expect.get("tenant"),
                         rotations=_ret_rotations() if expect.get("rotations") else None)
    assert r.ok is expect["ok"], r.error
    if not expect["ok"]:
        assert expect["error"] in r.error, r.error
        return
    for k in ("entries", "first_seq"):
        if k in expect:
            assert getattr(r, k) == expect[k], k
    if "pruned" in expect:
        assert r.pruned == (tuple(expect["pruned"]) if expect["pruned"] else None)
    if "tenant_range" in expect:
        assert r.tenant_range == tuple(expect["tenant_range"])
    if "note" in expect:
        assert any(expect["note"] in n for n in r.notes), r.notes
    if "notes" in expect:
        assert len(r.notes) == expect["notes"], r.notes


@pytest.mark.parametrize("case,expect", _cases("retention/expected.json", "audit_cases"))
def test_retention_audit_cases(case, expect):
    v = load("retention/expected.json")
    r = mv.audit_receipts(lines("retention", case.split(" ")[0]), v["receipts"], v["instance_pubkey"],
                          tenant=expect.get("tenant"))
    assert r.ok is expect["ok"], r.problems
    if expect.get("ledger_fails"):
        assert "ledger does not verify" in r.problems[0]
        return
    assert (r.checked, r.tenant_checked, r.before_retained) == (
        expect["checked"], expect["tenant_checked"], expect["before_retained"])


def test_retention_receipts_across_a_restore():
    v = load("retention/expected.json")
    case = v["restored_audit"]
    r = mv.audit_receipts(lines("retention", case["file"]), v["restored_receipts"], v["instance_pubkey"])
    assert r.ok is case["ok"]
    assert (r.checked, r.lost_in_restore, len(r.problems)) == (
        case["checked"], case["lost_in_restore"], case["problems"])


# --- receipts count their records (specs/14 §1, OAA 1.1) --------------------------------------

def _witness_receipts():
    try:
        return list(load("witness/expected.json").get("records", {}).items())
    except FileNotFoundError:
        return []


@pytest.mark.parametrize("name,expect", _witness_receipts())
def test_receipt_record_counts(name, expect):
    """Through Wolfgang's audit wrapper: the ledger must hold exactly the records a receipt counts,
    and a receipt's own count is checked without a ledger, with and without audit.passes."""
    w = load("witness/expected.json")
    rcpt, pub = w["receipts"][name], w["instance_pubkey"]
    r = audit.audit_receipts(lines("ledger", "valid.jsonl"), [rcpt], pub)
    assert r.ok is expect["ok"], r.problems
    if expect["ok"]:
        assert r.records_checked == 1
    else:
        assert any(expect["problem"] in p for p in r.problems), r.problems
    facts = audit.verify_receipt(rcpt, pub)
    if "with_passes" in expect:
        probs = audit.receipt_records_problems(facts, passes=True)
        assert bool(probs) is not expect["with_passes"]["ok"]
        assert any(expect["with_passes"]["problem"] in p for p in probs)


def test_receipts_command_shows_the_records_it_checked(tmp_path, monkeypatch):
    from wolfgang.plugins import malgra
    w = load("witness/expected.json")
    kept = tmp_path / "receipts.jsonl"
    monkeypatch.setattr(audit, "receipts_path", lambda: kept)
    for name in ("allowed, both records", "refused, its record"):
        audit.record_receipt(w["receipts"][name], "gw.example", kept)
    said = []
    ctx = type("Ctx", (), {"status": staticmethod(lambda text, kind="": said.append((kind, text)))})()
    malgra._cmd_receipts(f"audit {VEC / 'ledger' / 'valid.jsonl'} --pubkey {w['instance_pubkey']} "
                         f"--host gw.example", ctx)
    kind, text = said[-1]
    assert kind == "success" and "2 with the ledger holding exactly the records they count" in text, text


# --- posture attestations (specs/02) -----------------------------------------------------------

def test_posture_vector_and_its_ledger():
    pub = load("ledger/expected.json")["instance_pubkey"]
    body = mv.verify_posture(load("posture-attestation.json")["document"], pub)
    notes = mv.check_posture_ledger(body, lines("ledger", "valid.jsonl"), pub)
    assert any("cannot be checked" in n for n in notes)
    with pytest.raises(mv.VerifyError):
        mv.verify_posture(load("posture-attestation.json")["document"], "00" * 32)


# --- the wrapper Wolfgang calls ----------------------------------------------------------------

def test_the_audit_reports_an_unreadable_ledger_instead_of_raising():
    pub = load("ledger/expected.json")["instance_pubkey"]
    bad = lines("ledger", "valid.jsonl")
    bad[0] = '{"seq":1,' + bad[0][1:]                  # a duplicate key: two parsers would disagree
    r = audit.verify_ledger(bad, pub)
    assert not r.ok and "duplicate" in r.error
    a = audit.audit_receipts(bad, load("receipt-audit.json")["receipts"], pub)
    assert not a.ok and a.problems[0].startswith("ledger does not verify")


# --- OAA 1.2 and 1.4 receipts (specs/03 §1, §2 steps 6 and 7) ----------------------------------

def _receipt_vec(name):
    try:
        return load(name)
    except FileNotFoundError:
        return {}


R12 = _receipt_vec("receipt-1.2.json")
R14 = _receipt_vec("receipt-1.4.json")


def test_receipt_12_policy_hash_and_sent_bytes():
    f = mv.verify_receipt(R12["receipt"], R12["instance_pubkey"], R12["request"], R12["policy"],
                          bytes.fromhex(R12["sent_hex"]))
    assert f == R12["body"]
    with pytest.raises(mv.VerifyError, match="policy_hash"):
        mv.verify_receipt(R12["receipt"], R12["instance_pubkey"], policy=R12["wrong_policy"])
    with pytest.raises(mv.VerifyError, match="sent_sha256"):
        mv.verify_receipt(R12["receipt"], R12["instance_pubkey"], sent=b"other bytes")


@pytest.mark.parametrize("case", R12.get("reject", []), ids=lambda c: c["reason"])
def test_receipt_12_reject_cases(case):
    with pytest.raises(mv.VerifyError):
        mv.verify_receipt(case["receipt"], R12["instance_pubkey"])


def test_receipt_14_refusals_name_their_policy():
    for name, req in (("refusal", "request"), ("caller_refusal", "request"), ("pii_refusal", "pii_request")):
        f = mv.verify_receipt(R14[name], R14["instance_pubkey"], R14[req], R14["policy"])
        assert f["route"] == "none" and f["policy_hash"] == mv.canonical_sha256(R14["policy"])
    with pytest.raises(mv.VerifyError, match="not of this policy document"):
        mv.verify_receipt(R14["refusal"], R14["instance_pubkey"], policy=R14["wrong_policy"])
    with pytest.raises(mv.VerifyError, match="names no policy_hash"):
        mv.verify_receipt(R14["no_policy"], R14["instance_pubkey"], policy=R14["policy"])


@pytest.mark.parametrize("case", R14.get("reject", []), ids=lambda c: c["reason"])
def test_receipt_14_reject_cases(case):
    with pytest.raises(mv.VerifyError):
        mv.verify_receipt(case["receipt"], R14["instance_pubkey"])


# --- key commitments and possession (specs/01 §7.4, §7.5, OAA 1.3), through Wolfgang's wrapper --

def _kc_text(name):
    return VEC.joinpath("key-commitment", name).read_text(encoding="utf-8")


@pytest.mark.parametrize("case,expect", _cases("key-commitment/expected.json", "ledger_cases"))
def test_key_commitment_ledger_cases(case, expect):
    v = load("key-commitment/expected.json")
    name = expect.get("file", case.split(" ")[0].rstrip(","))
    rots = audit.load_rotations(_kc_text(expect["rotations"])) if expect.get("rotations") else None
    r = audit.verify_ledger(_kc_text(name).splitlines(), v["keys"][expect["pin"]], rotations=rots)
    assert r.ok is expect["ok"], r.error
    if expect["ok"]:
        assert r.entries == expect["entries"] and len(r.keys) == expect["keys"]
    else:
        assert expect["error"] in r.error, r.error


@pytest.mark.parametrize("case,expect", _cases("key-commitment/expected.json", "records"))
def test_key_commitment_record_cases(case, expect):
    v = load("key-commitment/expected.json")
    recs = []
    for name in expect["records"]:
        recs += audit.load_rotations(_kc_text(name))
    if expect["ok"]:
        assert len(mv.key_state(v["keys"][expect["pin"]], recs)[0]) == expect["keys"]
    else:
        with pytest.raises(mv.VerifyError, match=expect["error"]):
            mv.key_state(v["keys"][expect["pin"]], recs)


def test_posture_names_its_build():
    p = load("posture-build.json")
    body = mv.verify_posture(p, R12["instance_pubkey"])
    mv.check_posture_build(body, bytes.fromhex(p["binary_hex"]))
    with pytest.raises(mv.VerifyError, match="build.sha256"):
        mv.check_posture_build(body, bytes.fromhex(p["front_binary_hex"]))
