"""Parse skill knowledge files into graph-memory entries.

Skills keep *instructions* in SKILL.md. Domain *facts* live in knowledge files
under a skill's ``knowledge/`` dir and are indexed into the memory graph under
namespace ``skill:<name>`` so the skill can retrieve them via the recall tool.

Knowledge-file format (adapted from a prior web-agent project's
skill_indexer.py): a markdown file with one or more

    ## Entry: <title>

    ```yaml
    id: <id>
    importance: 0.8
    tags: [a, b]
    connects-to: [other-id]
    ```

    <free-text content>

If a file has no ``## Entry:`` blocks it is indexed as a single entry.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

try:
    import yaml as _yaml
except Exception:
    _yaml = None

_ENTRY_RE = re.compile(r"^##\s+Entry:\s+(.+)$")
_FENCE = "```"


def _parse_yaml(block: str) -> dict:
    if _yaml is not None:
        try:
            data = _yaml.safe_load(block)
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}
    # Minimal fallback: key: value and key: [a, b].
    out: dict[str, Any] = {}
    for ln in block.splitlines():
        if ":" not in ln:
            continue
        k, v = ln.split(":", 1)
        k, v = k.strip(), v.strip()
        if v.startswith("[") and v.endswith("]"):
            out[k] = [x.strip().strip("'\"") for x in v[1:-1].split(",") if x.strip()]
        elif v:
            out[k] = v.strip("'\"")
    return out


def _strip_frontmatter(lines: list[str]) -> int:
    if lines and lines[0].strip() == "---":
        for i in range(1, len(lines)):
            if lines[i].strip() == "---":
                return i + 1
    return 0


def parse_knowledge_file(path: Path) -> list[dict]:
    """Return a list of {id, title, content, importance, tags, connects_to}."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except Exception:
        return []
    lines = text.splitlines()
    start = _strip_frontmatter(lines)

    entry_starts = [i for i in range(start, len(lines)) if _ENTRY_RE.match(lines[i])]
    if not entry_starts:
        body = "\n".join(lines[start:]).strip()
        if not body:
            return []
        return [{"id": Path(path).stem, "title": Path(path).stem.replace("-", " "),
                 "content": body, "importance": 0.8, "tags": [], "connects_to": []}]

    entries = []
    for idx, s in enumerate(entry_starts):
        end = entry_starts[idx + 1] if idx + 1 < len(entry_starts) else len(lines)
        title = _ENTRY_RE.match(lines[s]).group(1).strip()

        meta, content_lines, i = {}, [], s + 1
        # optional fenced yaml right after the header
        while i < end and not lines[i].strip():
            i += 1
        if i < end and lines[i].strip().startswith(_FENCE):
            j = i + 1
            buf = []
            while j < end and not lines[j].strip().startswith(_FENCE):
                buf.append(lines[j])
                j += 1
            meta = _parse_yaml("\n".join(buf))
            i = j + 1
        content_lines = lines[i:end]
        content = "\n".join(content_lines).strip()

        entries.append({
            "id": str(meta.get("id") or f"{Path(path).stem}-{title.lower().replace(' ', '-')[:40]}"),
            "title": title,
            "content": content,
            "importance": float(meta.get("importance", 0.8) or 0.8),
            "tags": list(meta.get("tags") or []),
            "connects_to": list(meta.get("connects-to") or meta.get("connects_to") or []),
        })
    return entries


def discover_knowledge_files(skill_base: Path) -> list[Path]:
    """Knowledge files for a skill: <skill>/knowledge/*.md (prefer *.knowledge.md)."""
    kdir = Path(skill_base) / "knowledge"
    if not kdir.is_dir():
        return []
    files = sorted(kdir.glob("*.knowledge.md"))
    if not files:
        files = sorted(kdir.glob("*.md"))
    return files


def index_skill_knowledge(backend, skill_name: str, skill_base: Path) -> int:
    """(Re)index a skill's knowledge files into namespace skill:<name>.
    Returns the number of entries indexed. No-op if the backend isn't available."""
    if backend is None or not getattr(backend, "available", False):
        return 0
    files = discover_knowledge_files(skill_base)
    if not files:
        return 0
    ns = f"skill:{skill_name}"
    backend.clear(ns)  # fresh reindex (cheap; files are small)
    count = 0
    for f in files:
        for e in parse_knowledge_file(f):
            body = f"{e['title']}\n\n{e['content']}".strip()
            if not body:
                continue
            tags = set(e.get("tags") or []) | {skill_name, "knowledge"}
            backend.add(ns, body, tags=tags, importance=e.get("importance", 0.8))
            count += 1
    return count
