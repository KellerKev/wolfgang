"""The receipt of a refused request (HTTP 403), OAA specs/14 §1.

A gateway signs a receipt for every request it refuses: `policy: block`, the rule, and since OAA 1.1
how many of the request's records its ledger holds (`records`, at least 1: a refusal is always
recorded). Wolfgang checks it like an answer's: verified with the instance key and against the
request sent, kept for `/receipts audit`, its count checked. What the user sees stays a refusal
either way; a missing or bad receipt, or a refusal the gateway did not record, is logged, and with
`malgra_require_receipt` reported in addition to the refusal, never instead of it.

Offline: the plaintext path uses the fake `requests` of test_malgra_hosted, the encrypted channel
the gateway stand-in of test_malgra_channel_v2.
"""
import json
import logging

import pytest

from wolfgang.plugins import malgra
from wolfgang.plugins.malgra import audit
from tests.test_malgra_channel_v2 import Gateway, _ask, _Resp, channels  # noqa: F401  (fixture)
from tests.test_malgra_hosted import (API_KEY, FakeRequests, _bound, _facts, _instance_key, _receipt,
                                      _rsa_keypair, clean_state)  # noqa: F401  (fixture)

HI = [{"role": "user", "content": "hi"}]
REFUSAL = {"policy": "block", "route": "none", "rule": "policy_block", "pii": "none"}


class _Refused:
    """A plaintext 403 from the gateway, with whatever headers it sent."""

    def __init__(self, status, headers):
        self.status_code, self.headers = status, dict(headers)
        self.text = json.dumps({"error": {"message": "blocked by policy", "code": "policy_block"}})


class _RefusingRequests(FakeRequests):
    def __init__(self, resp_headers=None, status=403):
        super().__init__(resp_headers)
        self.status = status

    def post(self, url, json=None, headers=None, stream=False, timeout=None, **kw):
        self.captured.update(url=url, payload=json, headers=dict(headers or {}))
        hdrs = self.resp_headers(json) if callable(self.resp_headers) else self.resp_headers
        return _Refused(self.status, hdrs)


@pytest.fixture
def gw(app_mod, monkeypatch, tmp_path, clean_state):
    """A plaintext gateway model with a pinned instance key that refuses; returns (configure, key)."""
    malgra.reset_statements()
    keyfile, _ = _rsa_keypair(tmp_path)
    sk, pub_hex = _instance_key()
    monkeypatch.setattr(app_mod, "MODEL", "gw", raising=False)

    def configure(*, required, headers, status=403):
        extra = {"malgra_instance_pubkey": pub_hex}
        if required:
            extra["malgra_require_receipt"] = True
        app_mod.add_custom_model("gw", "https://gw.example.com", backend="malgra", model_id="c",
                                 api_key=API_KEY, jwt_key_file=keyfile, jwt_sub="wolfgang-1", **extra)
        monkeypatch.setattr(app_mod, "requests", _RefusingRequests(headers, status))

    yield configure, sk
    malgra.reset_statements()


def _signed(sk, **over):
    """A refusal receipt bound to whatever request is sent."""
    return lambda payload: {"X-Malgra-Receipt": _receipt(sk, _bound(_facts(**dict(REFUSAL, **over)), payload))}


def _refusal(app_mod) -> str:
    with pytest.raises(Exception) as e:
        app_mod.call_openai_compatible(HI, "sys", stream_callback=[].append)
    assert not isinstance(e.value, malgra.ReceiptRefused)      # the refusal stays the refusal
    return str(e.value)


def _kept() -> list:
    return [json.loads(__import__("base64").urlsafe_b64decode(r.split(".")[1] + "=="))
            for r in audit.kept_receipts()]


# --- the plaintext path ----------------------------------------------------------------------------

@pytest.mark.parametrize("required", [False, True])
def test_a_good_refusal_receipt_is_kept_and_audited(app_mod, gw, caplog, required):
    configure, sk = gw
    configure(required=required, headers=_signed(sk, records=1, req="req-403"))
    with caplog.at_level(logging.WARNING):
        msg = _refusal(app_mod)
    assert "403" in msg and "blocked by policy" in msg and "receipt problem" not in msg
    kept = _kept()
    assert kept[-1]["policy"] == "block" and kept[-1]["req"] == "req-403" and kept[-1]["records"] == 1
    assert not [r for r in caplog.records if "refusal" in r.getMessage()]


def test_a_refusal_the_gateway_did_not_record_is_flagged(app_mod, gw, caplog):
    configure, sk = gw
    configure(required=False, headers=_signed(sk, records=0, req="req-0"))
    with caplog.at_level(logging.WARNING):
        msg = _refusal(app_mod)
    warned = [r.getMessage() for r in caplog.records if "did not record a refusal" in r.getMessage()]
    assert warned and "req-0" in warned[0]
    assert "receipt problem" not in msg                         # not required: logged only
    assert _kept()[-1]["records"] == 0                          # kept: it is the evidence

    configure(required=True, headers=_signed(sk, records=0, req="req-0b"))
    msg = _refusal(app_mod)
    assert "403" in msg and "blocked by policy" in msg          # still the refusal...
    assert "receipt problem" in msg and "did not record a refusal" in msg   # ...and the problem


@pytest.mark.parametrize("why", ["missing", "wrong key", "other request"])
def test_a_refusal_without_a_good_receipt_is_flagged_and_still_refused(app_mod, gw, caplog, why):
    configure, sk = gw
    other_sk, _ = _instance_key()
    other = {"model": "c", "messages": [{"role": "user", "content": "something else"}]}
    headers = {
        "missing": {},
        "wrong key": lambda p: {"X-Malgra-Receipt": _receipt(other_sk, _bound(_facts(**REFUSAL, records=1), p))},
        "other request": {"X-Malgra-Receipt": _receipt(sk, _bound(_facts(**REFUSAL, records=1), other))},
    }[why]
    configure(required=True, headers=headers)
    with caplog.at_level(logging.WARNING):
        msg = _refusal(app_mod)
    assert "403" in msg and "receipt problem" in msg
    assert ("sent no receipt" if why == "missing" else "does not verify") in msg
    assert any("refusal (HTTP 403)" in r.getMessage() for r in caplog.records)
    assert not audit.kept_receipts()                            # nothing unverified is kept


def test_an_error_before_governance_owes_no_receipt(app_mod, gw, caplog):
    """A 401 (a wrong key) never reached the policy: no receipt is expected, nothing is flagged."""
    configure, _ = gw
    configure(required=True, headers={}, status=401)
    with caplog.at_level(logging.WARNING):
        msg = _refusal(app_mod)
    assert "401" in msg and "receipt problem" not in msg
    assert not [r for r in caplog.records if "receipt" in r.getMessage()]


def test_receipts_counts_the_refusals(app_mod, gw):
    configure, sk = gw
    configure(required=False, headers=_signed(sk, records=1, req="a"))
    _refusal(app_mod)
    _refusal(app_mod)

    class _Ctx:
        lines = []

        def status(self, msg, level=""):
            self.lines.append(msg)
    ctx = _Ctx()
    malgra._cmd_receipts("", ctx)
    assert "gw.example.com: 2 receipt(s), 2 of them refusals" in ctx.lines[0]


# --- the encrypted channel -----------------------------------------------------------------------

class _RefusingGateway(Gateway):
    """The version 3 stand-in refusing every request with a sealed 403 and, if given, a receipt."""

    def __init__(self, *, facts=None, signer=None):
        super().__init__(versions=(1, 2, 3), mode="unary")
        self.facts, self.signer = facts, signer

    def _serve(self, data, headers):
        r = super()._serve(data, headers)
        hdrs = dict(r.headers)
        if self.facts is not None:
            facts = dict(self.facts, request_sha256=malgra.prompt_sha256(self.requests[-1]))
            hdrs["X-Malgra-Receipt"] = _receipt(self.signer or self.instance, facts)
        return _Resp(status=403, headers=hdrs, content=r.content)


def _channel_refusal(gw, monkeypatch, **kw) -> str:
    with pytest.raises(Exception) as e:
        _ask(gw, monkeypatch, **kw)
    assert not isinstance(e.value, malgra.ReceiptRefused)
    assert "malgra error 403" in str(e.value)
    return str(e.value)


def test_channel_good_refusal_receipt_is_kept(channels, monkeypatch):
    gw = _RefusingGateway(facts=_facts(**REFUSAL, records=1, req="ch-1"))
    msg = _channel_refusal(gw, monkeypatch, require_receipt=True)
    assert "receipt problem" not in msg
    assert _kept()[-1]["req"] == "ch-1" and _kept()[-1]["policy"] == "block"


def test_channel_unrecorded_refusal_is_flagged(channels, monkeypatch, caplog):
    gw = _RefusingGateway(facts=_facts(**REFUSAL, records=0, req="ch-0"))
    with caplog.at_level(logging.WARNING):
        assert "receipt problem" not in _channel_refusal(gw, monkeypatch)
    assert any("did not record a refusal" in r.getMessage() for r in caplog.records)
    assert "did not record a refusal" in _channel_refusal(gw, monkeypatch, require_receipt=True)


@pytest.mark.parametrize("why", ["missing", "wrong key"])
def test_channel_refusal_without_a_good_receipt_is_flagged(channels, monkeypatch, why):
    other_sk, _ = _instance_key()
    gw = (_RefusingGateway() if why == "missing"
          else _RefusingGateway(facts=_facts(**REFUSAL, records=1), signer=other_sk))
    msg = _channel_refusal(gw, monkeypatch, require_receipt=True)
    assert "receipt problem" in msg
    assert ("sent no receipt" if why == "missing" else "does not verify") in msg
