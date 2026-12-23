"""`malgra_require_receipt` and the record count of a receipt (OAA specs/14 §1 and §6, OAA 1.1).

A receipt proves how a request was governed only to the party that holds it. With
`malgra_require_receipt = true` a model's answer is used only when it comes with a verified receipt
bound to the request sent; otherwise it is refused before any of it is shown. Every verified
receipt's `records` count is checked: a refusal counted with no record, or an allowed request
counted with none for a caller whose signed statement says every allowed request is recorded, is
the gateway's signed word that it did not record the request.

Offline: the plaintext path uses the fake `requests` of test_malgra_hosted, the encrypted channel
the gateway stand-in of test_malgra_channel_v2.
"""
import logging
import time

import pytest

from wolfgang.engine.retry import is_transient_error
from wolfgang.plugins import malgra
from tests.test_malgra_channel_v2 import Gateway, _ask, _Resp, channels  # noqa: F401  (fixture)
from tests.test_malgra_hosted import (API_KEY, FakeRequests, _StreamResp, _bound, _facts, _instance_key,
                                      _receipt, _rsa_keypair, _text, clean_state)  # noqa: F401  (fixture)

HI = [{"role": "user", "content": "hi"}]


class _Watched(FakeRequests):
    """FakeRequests that notes whether the body was read and the response closed."""

    def __init__(self, resp_headers=None):
        super().__init__(resp_headers)
        self.body_read = False
        self.closed = False

    def post(self, url, json=None, headers=None, stream=False, timeout=None, **kw):
        outer = self
        resp = super().post(url, json=json, headers=headers, stream=stream, timeout=timeout, **kw)

        class _R(_StreamResp):
            def iter_lines(self):
                outer.body_read = True
                yield from super().iter_lines()

            def close(self):
                outer.closed = True

        return _R(resp.headers)


@pytest.fixture
def gw(app_mod, monkeypatch, tmp_path, clean_state):
    """A plaintext gateway model with a pinned instance key; returns (configure, signing key)."""
    malgra.reset_statements()
    keyfile, _ = _rsa_keypair(tmp_path)
    sk, pub_hex = _instance_key()
    monkeypatch.setattr(app_mod, "MODEL", "gw", raising=False)

    def configure(*, required, pinned=True, headers=None):
        extra = {"malgra_instance_pubkey": pub_hex} if pinned else {}
        if required:
            extra["malgra_require_receipt"] = True
        app_mod.add_custom_model("gw", "https://gw.example.com", backend="malgra", model_id="c",
                                 api_key=API_KEY, jwt_key_file=keyfile, jwt_sub="wolfgang-1", **extra)
        fake = _Watched(headers if headers is not None else {})
        monkeypatch.setattr(app_mod, "requests", fake)
        return fake

    yield configure, sk
    malgra.reset_statements()


def _signed(sk, **over):
    """Response headers carrying a receipt bound to whatever request is sent."""
    return lambda payload: {"X-Malgra-Route": "local",
                            "X-Malgra-Receipt": _receipt(sk, _bound(_facts(**over), payload))}


def _call(app_mod, streamed):
    return app_mod.call_openai_compatible(HI, "sys", stream_callback=streamed.append)


# --- malgra_require_receipt on the plaintext path -------------------------------------------------

def test_required_and_missing_is_refused_before_anything_is_shown(app_mod, gw):
    configure, _ = gw
    fake = configure(required=True, headers={"X-Malgra-Route": "local"})
    streamed = []
    with pytest.raises(malgra.ReceiptRefused, match="sent no receipt") as e:
        _call(app_mod, streamed)
    assert not fake.body_read and fake.closed and streamed == []
    assert "malgra_require_receipt" in str(e.value)
    assert not is_transient_error(e.value)          # a refused answer is not asked for again


@pytest.mark.parametrize("why", ["wrong key", "no key", "other request", "unbound", "malformed"])
def test_required_and_unverifiable_is_refused(app_mod, gw, why):
    configure, sk = gw
    other_sk, _ = _instance_key()
    other = {"model": "c", "messages": [{"role": "user", "content": "something else"}]}
    headers = {
        "wrong key": lambda p: {"X-Malgra-Receipt": _receipt(other_sk, _bound(_facts(), p))},
        "no key": _signed(sk),
        "other request": {"X-Malgra-Receipt": _receipt(sk, _bound(_facts(), other))},
        "unbound": {"X-Malgra-Receipt": _receipt(sk, _facts())},
        "malformed": {"X-Malgra-Receipt": "v1.not-a-receipt"},
    }[why]
    fake = configure(required=True, pinned=why != "no key", headers=headers)
    streamed = []
    with pytest.raises(malgra.ReceiptRefused, match="no instance key" if why == "no key" else "does not verify"):
        _call(app_mod, streamed)
    assert not fake.body_read and streamed == []


def test_required_and_valid_is_served(app_mod, gw):
    configure, sk = gw
    fake = configure(required=True, headers=_signed(sk, records=1, req="r-1"))
    out = _call(app_mod, [])
    assert _text(out) == "hello gateway" and fake.body_read
    assert malgra.last_receipt()["records"] == 1


def test_not_required_and_missing_is_served_as_before(app_mod, gw):
    configure, _ = gw
    configure(required=False, headers={"X-Malgra-Route": "local"})
    assert _text(_call(app_mod, [])) == "hello gateway"
    assert malgra.last_receipt() is None


def test_other_recording_failures_are_still_swallowed(app_mod, gw, monkeypatch):
    configure, _ = gw
    configure(required=True, headers={})

    def broken(*a, **k):
        raise RuntimeError("the keystore is gone")
    monkeypatch.setattr(malgra, "record_response_headers", broken)
    assert _text(_call(app_mod, [])) == "hello gateway"


# --- the receipt's record count (specs/14 §1) ----------------------------------------------------

def test_a_refusal_counted_with_no_record_is_warned_and_refused_when_required(app_mod, gw, caplog):
    configure, sk = gw
    hdrs = _signed(sk, policy="block", route="none", rule="pii_block", records=0, req="req-77")
    configure(required=False, headers=hdrs)
    # a signed block on a 200 is a refusal (OAA specs/10 §7), not the model's answer
    with caplog.at_level(logging.WARNING), pytest.raises(malgra.GatewayRefused) as e:
        _call(app_mod, [])
    assert "rule: pii_block" in str(e.value) and "receipt problem" not in str(e.value)
    warned = [r.getMessage() for r in caplog.records if "did not record a refusal" in r.getMessage()]
    assert warned and "req-77" in warned[0]
    assert malgra.last_receipt()["records"] == 0              # still kept: it is the evidence

    fake = configure(required=True, headers=hdrs)
    with pytest.raises(malgra.GatewayRefused, match="did not record a refusal"):
        _call(app_mod, [])
    assert not fake.body_read


def test_audit_passes_from_the_statement_makes_an_allowed_request_need_a_record(app_mod, gw, caplog):
    configure, sk = gw
    hdrs = _signed(sk, policy="allow", records=0, req="req-9")
    configure(required=True, headers=hdrs)
    # no statement held: an allowed request may go unrecorded (only decisions are recorded)
    assert _text(_call(app_mod, [])) == "hello gateway"

    cm = __import__("wolfgang.app", fromlist=["app"]).get_custom_model("gw")
    malgra._STATEMENTS[malgra._statement_key(cm)] = (
        time.time(), malgra.STATEMENT_TTL_SECS,
        {"kind": "governance", "audit": {"passes": True}, "_verified": True})
    assert malgra.cached_audit_passes(cm) is True
    with caplog.at_level(logging.WARNING), pytest.raises(malgra.ReceiptRefused, match="audit.passes"):
        _call(app_mod, [])
    assert any("req-9" in r.getMessage() for r in caplog.records)

    configure(required=True, headers=_signed(sk, policy="allow", records=1, req="req-10"))
    assert _text(_call(app_mod, [])) == "hello gateway"
    # a 1.0 gateway's receipt has no count: accepted as before
    configure(required=True, headers=_signed(sk))
    assert _text(_call(app_mod, [])) == "hello gateway"


def test_an_unverified_statement_says_nothing_about_passes(app_mod, gw):
    configure, _ = gw
    configure(required=False)
    cm = __import__("wolfgang.app", fromlist=["app"]).get_custom_model("gw")
    key = malgra._statement_key(cm)
    malgra._STATEMENTS[key] = (time.time(), 60, malgra._failed_statement("unsigned"))
    assert malgra.cached_audit_passes(cm) is None
    malgra._STATEMENTS[key] = (time.time() - 3600, 600,
                               {"kind": "governance", "audit": {"passes": True}, "_verified": True})
    assert malgra.cached_audit_passes(cm) is None              # no longer held


# --- the encrypted channel -----------------------------------------------------------------------

class _ReceiptGateway(Gateway):
    """The version 3 stand-in, signing a receipt for the request it decrypted."""

    def __init__(self, *, facts=None, **kw):
        super().__init__(versions=(1, 2, 3), **kw)
        self.facts = facts
        self.consumed = self.closed = False

    def _serve(self, data, headers):
        r = super()._serve(data, headers)
        if self.facts is not None:
            facts = dict(self.facts, request_sha256=malgra.prompt_sha256(self.requests[-1]))
            r.headers["X-Malgra-Receipt"] = _receipt(self.instance, facts)
        outer, body = self, r.content

        class _R:
            status_code, text, headers = 200, "", r.headers

            @property
            def content(self):
                outer.consumed = True
                return body

            def iter_content(self, chunk_size=8192):
                outer.consumed = True
                yield from _Resp(content=body).iter_content(chunk_size)

            def close(self):
                outer.closed = True

        return _R()


@pytest.mark.parametrize("mode", ["stream", "unary"])
def test_encrypted_channel_required_and_missing_is_refused(channels, monkeypatch, mode):
    gw = _ReceiptGateway(mode=mode, reply="one two")
    with pytest.raises(malgra.ReceiptRefused, match="sent no receipt"):
        _ask(gw, monkeypatch, require_receipt=True)
    assert gw.requests and not gw.consumed and gw.closed


@pytest.mark.parametrize("mode", ["stream", "unary"])
def test_encrypted_channel_required_and_valid_is_served(channels, monkeypatch, mode):
    gw = _ReceiptGateway(mode=mode, reply="one two", facts=_facts(records=1, req="r-2"))
    assert _ask(gw, monkeypatch, require_receipt=True) == "one two"
    assert malgra.last_receipt()["records"] == 1


def test_encrypted_channel_records_problem_refused_when_required(channels, monkeypatch):
    gw = _ReceiptGateway(mode="stream", facts=_facts(records=0, req="r-3"))
    assert _ask(gw, monkeypatch) == "forty two"                            # not required: warned only
    gw.consumed = False
    with pytest.raises(malgra.ReceiptRefused, match="audit.passes"):
        _ask(gw, monkeypatch, require_receipt=True, audit_passes=True)
    assert not gw.consumed
