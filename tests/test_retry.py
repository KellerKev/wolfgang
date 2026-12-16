"""Transient-error retry/backoff."""
import pytest

from wolfgang.engine.retry import call_with_retry, is_transient_error


def test_transient_classification():
    assert is_transient_error(Exception("Connection reset by peer"))
    assert is_transient_error(Exception("HTTP 503 Service Unavailable"))
    assert is_transient_error(Exception("Request timed out"))
    assert not is_transient_error(ValueError("bad argument"))
    assert not is_transient_error(Exception("401 Unauthorized"))


def test_retries_transient_then_succeeds():
    calls = {"n": 0}

    def flaky():
        calls["n"] += 1
        if calls["n"] < 3:
            raise Exception("connection error")
        return "ok"

    out = call_with_retry(flaky, attempts=3, sleep=lambda *_: None, rand=lambda: 0.0)
    assert out == "ok"
    assert calls["n"] == 3


def test_non_transient_raises_immediately():
    calls = {"n": 0}

    def boom():
        calls["n"] += 1
        raise ValueError("nope")

    with pytest.raises(ValueError):
        call_with_retry(boom, attempts=5, sleep=lambda *_: None)
    assert calls["n"] == 1  # no retries for non-transient


def test_gives_up_after_attempts():
    calls = {"n": 0}
    seen = []

    def always():
        calls["n"] += 1
        raise Exception("503 overloaded")

    with pytest.raises(Exception):
        call_with_retry(
            always, attempts=3, sleep=lambda *_: None, rand=lambda: 0.5,
            on_retry=lambda i, e, d: seen.append((i, d)),
        )
    assert calls["n"] == 3
    assert len(seen) == 2  # retried twice before final failure
