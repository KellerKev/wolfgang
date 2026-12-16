"""Canonical JSON: the JSON Canonicalization Scheme, RFC 8785 (OAA specs/00 §3).

Every value that is hashed or signed for an OAA gateway goes through `canonical()`: request
bodies (the attestation's prompt_sha256), tool-call arguments, sandbox vouchers and profiles, and
the guard service's tokens. Checked against the examples in the RFC and against the OAA vectors.
"""
from __future__ import annotations

import json

MAX_SAFE_INTEGER = 2 ** 53 - 1


class CanonicalError(ValueError):
    """The value has no canonical form (NaN, an integer beyond the range of a double, a lone surrogate)."""


def es_number(x: float) -> str:
    """A double as ECMAScript's Number::toString writes it (RFC 8785 §3.2.2.3)."""
    if x != x or x in (float("inf"), float("-inf")):
        raise CanonicalError("NaN and Infinity have no canonical form")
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


class DuplicateKeyError(ValueError):
    """A JSON text repeats a key in one object (OAA specs/00 §3: two parsers would read it differently)."""


def _no_constant(name: str):
    raise ValueError(f"{name} is not JSON")


def loads_strict(text):
    """Parse JSON text, refusing an object that repeats a key and the non-JSON constants NaN and
    Infinity. Raises DuplicateKeyError or ValueError."""
    def pairs(items):
        out = {}
        for k, v in items:
            if k in out:
                raise DuplicateKeyError(f"duplicate object key {k!r}")
            out[k] = v
        return out
    if isinstance(text, (bytes, bytearray)):
        text = text.decode("utf-8")
    return json.loads(text, object_pairs_hook=pairs, parse_constant=_no_constant)


def canonical(obj) -> str:
    """The canonical JSON text of `obj`."""
    if obj is None:
        return "null"
    if obj is True:
        return "true"
    if obj is False:
        return "false"
    if isinstance(obj, int):
        # Every JSON number is a double (RFC 8785): an integer a double cannot hold exactly is
        # written as the nearest double, which is what the other side computes after parsing.
        if abs(obj) > MAX_SAFE_INTEGER:
            try:
                return es_number(float(obj))
            except OverflowError:
                raise CanonicalError("integer too large for a double") from None
        return str(obj)
    if isinstance(obj, float):
        return es_number(obj)
    if isinstance(obj, str):
        out = json.dumps(obj, ensure_ascii=False)
        try:
            out.encode("utf-8")
        except UnicodeEncodeError:
            raise CanonicalError("a string holds a lone surrogate") from None
        return out
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(canonical(v) for v in obj) + "]"
    if isinstance(obj, dict):
        if not all(isinstance(k, str) for k in obj):
            raise CanonicalError("object keys must be strings")
        keys = sorted(obj, key=lambda k: k.encode("utf-16-be"))       # by UTF-16 code units
        return "{" + ",".join(canonical(k) + ":" + canonical(obj[k]) for k in keys) + "}"
    raise CanonicalError(f"{type(obj).__name__} has no JSON form")
