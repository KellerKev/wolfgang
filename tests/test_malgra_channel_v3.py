"""The encrypted channel, version 3 (OAA specs/06 §6): HPKE (RFC 9180) instead of RSA, and the
request's credentials sealed in the body instead of sent as headers. Against the gateway stand-in of
test_malgra_channel_v2, which speaks version 3 when it is given it.
"""
import json

import pytest

from wolfgang.plugins import malgra
from tests.test_malgra_channel_v2 import SECRET, Gateway, _ask, channels  # noqa: F401  (fixture)

BOTH = (1, 2, 3)


def test_version_3_is_chosen_and_the_credentials_travel_sealed(channels, monkeypatch):
    gw = Gateway(versions=BOTH)
    assert _ask(gw, monkeypatch) == "forty two"
    ch = malgra._CHANNELS["http://localhost"]
    assert ch.version == 3 and ch.server_authed and ch.instance_pubkey == gw.instance_hex
    assert gw.hellos[0]["versions"] == [3, 2] and SECRET not in json.dumps(gw.hellos[0])
    # the bearer is inside the sealed body, nowhere in the clear headers
    assert gw.sealed_headers[0]["authorization"] == "Bearer bearer"
    assert not any(k.lower() in ("authorization", "x-malgra-attestation") for k in gw.clear_headers[0])
    assert gw.requests[0]["messages"][0]["content"] == "hi"
    assert malgra._load_keystore()["channel:localhost"] == "3"


def test_version_3_stream(channels, monkeypatch):
    assert _ask(Gateway(versions=BOTH, mode="stream", reply="one two three"), monkeypatch) == "one two three"


@pytest.mark.parametrize("tamper,what", [("truncated", "cut short"), ("reordered", "not in its place")])
def test_version_3_streams_keep_their_order_and_end(channels, monkeypatch, tamper, what):
    with pytest.raises(malgra.ChannelError, match=what):
        _ask(Gateway(versions=BOTH, mode="stream", reply="one two three four", tamper=tamper), monkeypatch)


def test_version_3_answer_to_another_request_is_refused(channels, monkeypatch):
    with pytest.raises(malgra.ChannelError, match="not the answer to this request"):
        _ask(Gateway(versions=BOTH, tamper="other_request"), monkeypatch)


def test_version_3_keys_must_be_confirmed(channels, monkeypatch):
    gw = Gateway(versions=BOTH, tamper="confirm")
    with pytest.raises(malgra.ChannelError, match="did not confirm"):
        _ask(gw, monkeypatch)
    assert gw.requests == []


def test_version_3_key_must_be_signed_for_this_session(channels, monkeypatch):
    gw = Gateway(versions=BOTH, tamper="v3_sig_other_session")
    with pytest.raises(Exception):
        _ask(gw, monkeypatch)
    assert gw.requests == [] and len(gw.sessions) == 1 and "c2s" not in gw.sessions["sess-1"]


def test_a_version_2_gateway_is_still_served_with_its_label(channels, monkeypatch):
    # a version 2 gateway checks the proof with the version 2 label: the client offers again
    gw = Gateway(versions=(1, 2))
    assert _ask(gw, monkeypatch) == "forty two"
    assert malgra._CHANNELS["http://localhost"].version == 2
    assert [h["versions"] for h in gw.hellos] == [[3, 2], [2]]
    assert malgra._load_keystore()["channel:localhost"] == "2"


def test_no_downgrade_once_a_gateway_spoke_version_3(channels, monkeypatch):
    assert _ask(Gateway(versions=BOTH), monkeypatch) == "forty two"
    malgra._CHANNELS.clear()
    old = Gateway(versions=(1, 2))                 # the same host now answers version 2 only
    with pytest.raises(malgra.ChannelError, match="downgrade"):
        _ask(old, monkeypatch)
    assert old.requests == []
    malgra._CHANNELS.clear()
    with pytest.raises(malgra.ChannelError, match="downgrade"):
        _ask(Gateway(versions=(1,), secret=None), monkeypatch, secret=None)


def test_version_3_can_be_required_by_configuration(channels, monkeypatch):
    with pytest.raises(malgra.ChannelError, match="downgrade"):
        _ask(Gateway(versions=(1, 2)), monkeypatch, channel_min=3)
    malgra._CHANNELS.clear()
    assert _ask(Gateway(versions=BOTH, secret=None), monkeypatch, secret=None, channel_min=3) == "forty two"


def test_version_3_without_a_secret(channels, monkeypatch):
    gw = Gateway(versions=BOTH, secret=None)
    assert _ask(gw, monkeypatch, secret=None) == "forty two"
    assert malgra._CHANNELS["http://localhost"].version == 3


def test_a_sealed_refusal_is_read_as_the_refusal(channels, monkeypatch):
    gw = Gateway(versions=BOTH)
    serve = gw._serve

    def refuse(data, headers):
        serve(data, headers)                      # opens the request, as the gateway would
        sid = headers["X-Malgra-Session"]
        from tests.test_malgra_channel_v2 import _Resp
        return _Resp(status=401, headers={"X-Malgra-Encrypted": "unary", "X-Malgra-Channel": "3"},
                     content=gw._seal(sid, data[:12], 0, True, b'{"error":"invalid agent token"}'))
    gw._serve = refuse
    with pytest.raises(Exception, match="401: .*invalid agent token"):
        _ask(gw, monkeypatch)
