"""Transient-error retry with exponential backoff + jitter.

Wraps a model-provider call so a network blip or 5xx doesn't kill the turn.
Time/randomness are injected so the policy is unit-testable offline.
"""
from __future__ import annotations

import random
import time
from typing import Callable

_TRANSIENT_MARKERS = (
    "timeout", "timed out", "connection", "temporarily unavailable",
    "overloaded", "rate limit", "too many requests",
    " 429", " 500", " 502", " 503", " 504",
    "502", "503", "504", "ecconnreset", "reset by peer",
)


def is_transient_error(exc: BaseException) -> bool:
    """Heuristic: is this exception worth retrying?"""
    # An exception that says it is not transient (a refusal, a conflicting header) is never retried,
    # whatever its text contains.
    if getattr(exc, "transient", None) is False:
        return False
    # requests' transient exception types, if available.
    try:
        import requests
        if isinstance(exc, (requests.exceptions.ConnectionError,
                            requests.exceptions.Timeout,
                            requests.exceptions.ChunkedEncodingError)):
            return True
    except Exception:
        pass
    msg = str(exc).lower()
    return any(marker in msg for marker in _TRANSIENT_MARKERS)


def call_with_retry(
    fn: Callable[[], object],
    *,
    attempts: int = 3,
    base_delay: float = 0.5,
    max_delay: float = 8.0,
    on_retry: Callable[[int, BaseException, float], None] | None = None,
    is_transient: Callable[[BaseException], bool] = is_transient_error,
    sleep: Callable[[float], None] = time.sleep,
    rand: Callable[[], float] = random.random,
):
    """Call fn(); retry on transient errors up to `attempts` total tries.

    Non-transient errors (and the final attempt) re-raise immediately.
    """
    attempts = max(1, int(attempts))
    last_exc: BaseException | None = None
    for i in range(attempts):
        try:
            return fn()
        except BaseException as e:  # noqa: BLE001 — re-raised below if not retryable
            last_exc = e
            if i == attempts - 1 or not is_transient(e):
                raise
            delay = min(max_delay, base_delay * (2 ** i))
            delay = delay / 2 + rand() * (delay / 2)  # full-ish jitter
            if on_retry is not None:
                on_retry(i + 1, e, delay)
            sleep(delay)
    # Unreachable, but keep type-checkers happy.
    raise last_exc  # type: ignore[misc]
