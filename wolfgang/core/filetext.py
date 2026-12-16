"""The text of a file for the model: text files as they are, PDFs page by page, and binary files
recognised so they are not shown as unreadable bytes.

This file is also the `grep` worker. `grep` runs it as its own process
(`python -I filetext.py`), so a pattern that backtracks without end (Python's `re` holds the
interpreter lock while it matches) can be stopped by ending that process. For that it imports
nothing but the standard library and pypdf.

Worker protocol, one JSON object per line:
  stdin:  {"pattern": str, "ignore_case": bool, "max_hits": int, "deadline_s": float},
          then one file path per line (closed when there are no more)
  stdout: {"ack": n} after each file and every 500 lines, {"hit": "path:line:text"},
          {"partial": "path (pages 1-k of n)"}, {"binary": 1}, and {"done": true} at the end
"""
from __future__ import annotations

import json
import re
import sys
import time

PAGE_MARK = "--- page "


class PdfLocked(Exception):
    """The PDF needs a password."""


def file_head(path: str, n: int = 8192) -> bytes:
    with open(path, "rb") as f:
        return f.read(n)


def is_pdf(head: bytes) -> bool:
    return b"%PDF-" in head[:1024]


def looks_binary(head: bytes) -> bool:
    """A NUL byte in the first block, and no UTF-16 byte order mark: not text."""
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        return False
    return b"\x00" in head


def open_pdf(path: str):
    """A pypdf reader, opened with an empty password when the PDF is encrypted with one."""
    from pypdf import PdfReader
    reader = PdfReader(path)
    if reader.is_encrypted:
        try:
            opened = reader.decrypt("")     # many PDFs are encrypted with an empty password
        except Exception:
            opened = 0
        if not opened:
            raise PdfLocked()
    return reader


def page_lines(reader, n: int, total: int) -> list[str]:
    """Page `n` (0-based) as lines: a `--- page N of M ---` line, then its text."""
    try:
        text = reader.pages[n].extract_text() or ""
    except Exception as e:  # one damaged page should not lose the rest
        text = f"[this page could not be read: {e}]"
    return [f"{PAGE_MARK}{n + 1} of {total} ---\n"] + [line + "\n" for line in text.splitlines()]


# --- the grep worker ----------------------------------------------------------------------------

def _emit(obj: dict) -> None:
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def _search_pdf(path: str, pattern, hits: list, max_hits: int, deadline: float) -> None:
    try:
        reader = open_pdf(path)
        total = len(reader.pages)
    except Exception:
        return                                   # password-protected or damaged: nothing to search
    line_num = 0
    for n in range(total):
        if time.monotonic() > deadline:
            _emit({"partial": f"{path} (pages 1-{n} of {total})"})
            return
        for line in page_lines(reader, n, total):
            line_num += 1
            if line.startswith(PAGE_MARK):
                continue
            if pattern.search(line[:2000]):
                hit = f"{path}:{line_num}:[page {n + 1}] {line.rstrip()[:100]}"
                hits.append(hit)
                _emit({"hit": hit})
                if len(hits) >= max_hits:
                    return
        _emit({"ack": 0})


def _search_text(path: str, pattern, hits: list, max_hits: int) -> None:
    with open(path, errors="ignore") as f:
        for line_num, line in enumerate(f, 1):
            if line_num % 500 == 0:
                _emit({"ack": 0})
            if pattern.search(line[:2000]):
                hit = f"{path}:{line_num}:{line.rstrip()[:100]}"
                hits.append(hit)
                _emit({"hit": hit})
                if len(hits) >= max_hits:
                    return


def grep_worker(stdin=None) -> int:
    stdin = stdin or sys.stdin
    cfg = json.loads(stdin.readline())
    pattern = re.compile(cfg["pattern"], re.IGNORECASE if cfg.get("ignore_case") else 0)
    max_hits = int(cfg.get("max_hits") or 50)
    deadline = time.monotonic() + float(cfg.get("deadline_s") or 30)
    hits: list[str] = []
    done = 0
    for raw in stdin:
        path = raw.rstrip("\n")
        if not path:
            continue
        if time.monotonic() > deadline:
            break
        try:
            head = file_head(path)
            if is_pdf(head):
                _search_pdf(path, pattern, hits, max_hits, deadline)
            elif looks_binary(head):
                _emit({"binary": 1})
            else:
                _search_text(path, pattern, hits, max_hits)
        except Exception:
            pass
        done += 1
        _emit({"ack": done})
        if len(hits) >= max_hits:
            break
    _emit({"done": True})
    return 0


if __name__ == "__main__":
    raise SystemExit(grep_worker())
