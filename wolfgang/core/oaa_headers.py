"""The names of OAA's HTTP headers (OAA specs/00 §2.1).

Until OAA 1.2 every header began with `X-Malgra-`; from 1.3 each has a neutral name that begins
with `OAA-`, the rest unchanged (`X-Malgra-Receipt` is `OAA-Receipt`). The two carry the same value:

- whoever receives a header accepts it under either name, and refuses the message when both are
  present with different values (compared byte for byte): one of them was added by someone else;
- whoever sends one sends it under the neutral name and, until every counterpart reads that, under
  the earlier name as well, with the same value.

`get` and `both` are those two rules. Header names are matched without regard to case.
"""
from __future__ import annotations

from typing import Optional

NEW = "OAA-"
OLD = "X-Malgra-"


class HeaderConflict(Exception):
    """A message that carries a header under both names with different values. It is not used,
    and it is not sent again: the same message would conflict again."""

    transient = False

    def __init__(self, name: str, what: str = "response") -> None:
        self.name = name
        super().__init__(f"the {what} carries {NEW}{name} and {OLD}{name} with different values, so one "
                         f"of them was added by someone else; the {what} is not used (OAA specs/00 §2.1)")


def _raw(headers, name: str):
    if headers is None:
        return None
    if type(headers) is dict:              # a plain dict is case-sensitive; HTTP headers are not
        low = name.lower()
        for k, v in headers.items():
            if isinstance(k, str) and k.lower() == low:
                return v
        return None
    try:
        return headers.get(name)
    except Exception:
        return None


def get(headers, name: str, what: str = "response") -> Optional[str]:
    """The value of header `name` (without its prefix, e.g. "Receipt") under `OAA-name` or
    `X-Malgra-name`, stripped; None when absent or empty. Raises HeaderConflict when both names
    are present with different values."""
    new, old = _raw(headers, NEW + name), _raw(headers, OLD + name)
    if new is not None and old is not None and str(new) != str(old):
        raise HeaderConflict(name, what)
    value = new if new is not None else old
    if value is None:
        return None
    value = str(value).strip()
    return value or None


def both(name: str, value: str) -> dict:
    """Header `name` under both names, with the same value."""
    return {NEW + name: value, OLD + name: value}
