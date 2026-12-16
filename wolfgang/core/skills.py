from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class SkillDef:
    name: str
    description: str
    allowed_tools: list[str]
    base_path: Path
    location: str = "external"  # external|plugin|bundled
    is_required: bool = False   # "mandatory" — always injected into the system prompt
    triggers: list[str] = ()    # populated from description "Triggers: ..."
    enabled: bool = True        # disabled skills are neither injected nor loadable
    requires: tuple[str, ...] = ()  # other skills this one pulls in when loaded
    has_knowledge: bool = False  # a knowledge/ dir of graph-indexed domain facts


def _parse_frontmatter(md_text: str) -> dict[str, Any] | None:
    """Parse simple YAML-ish frontmatter, including block scalars.

    Handles `key: value`, list items (`  - item`), and YAML folded/literal block
    scalars (`description: >-` / `|` with indented continuation lines) — the latter
    is how every skill writes its (multi-line) description, so getting it right is
    what makes descriptions + `Triggers:` actually parse.

    Expected:
    ---
    name: foo
    description: >-
      a multi-line folded
      description with Triggers: a, b, c
    allowed-tools:
      - read
    ---
    """
    text = md_text.lstrip()
    if not text.startswith("---"):
        return None
    lines = text.splitlines()
    if not lines:
        return None
    try:
        end_idx = lines[1:].index("---") + 1
    except ValueError:
        return None

    fm_lines = lines[1:end_idx]
    out: dict[str, Any] = {}
    n = len(fm_lines)
    i = 0
    key = None
    while i < n:
        ln = fm_lines[i]
        if not ln.strip():
            i += 1
            continue
        # list item under the most recent key
        if ln.startswith("  - ") and key:
            out.setdefault(key, []).append(ln[4:].strip())
            i += 1
            continue
        if ":" in ln and not ln.startswith(" "):
            k, v = ln.split(":", 1)
            key = k.strip()
            v = v.strip()
            if v in (">", ">-", ">+", "|", "|-", "|+"):
                # block scalar: consume following indented (or blank) lines
                folded = v[0] == ">"
                block: list[str] = []
                i += 1
                while i < n and (not fm_lines[i].strip() or fm_lines[i].startswith(" ")):
                    block.append(fm_lines[i])
                    i += 1
                indents = [len(b) - len(b.lstrip()) for b in block if b.strip()]
                pad = min(indents) if indents else 0
                stripped = [b[pad:] if len(b) >= pad else b.strip() for b in block]
                if folded:
                    val = ""
                    for s in stripped:
                        if not s.strip():
                            val += "\n"
                        else:
                            val += ((" " if val and not val.endswith("\n") else "") + s.strip())
                    out[key] = val.strip()
                else:
                    out[key] = "\n".join(stripped).strip()
                continue
            out[key] = v if v else []
        i += 1
    return out


def _extract_triggers(desc: str) -> list[str]:
    """Extract `Triggers: ...` phrases from a description string."""
    if not desc:
        return []

    m = re.search(r"\bTriggers\s*:\s*(.+)$", desc, flags=re.IGNORECASE)
    if not m:
        return []

    raw = m.group(1).strip()
    if not raw:
        return []

    # Split on commas; keep short phrases.
    out: list[str] = []
    for part in raw.split(","):
        t = part.strip().strip("'\"")
        if not t:
            continue
        out.append(t)
    return out


def load_skills_from_paths(paths: list[str], *, location: str = "external") -> list[SkillDef]:
    skills: list[SkillDef] = []
    for p in paths:
        try:
            base = Path(p).expanduser()
            md = base / "SKILL.md"
            if not md.is_file():
                continue
            txt = md.read_text(encoding="utf-8")
            fm = _parse_frontmatter(txt) or {}
            name = str(fm.get("name") or "").strip()
            desc = str(fm.get("description") or "").strip()
            allowed = fm.get("allowed-tools") or fm.get("allowed_tools") or []
            if isinstance(allowed, str):
                allowed_tools = [allowed]
            elif isinstance(allowed, list):
                allowed_tools = [str(x) for x in allowed if str(x).strip()]
            else:
                allowed_tools = []

            if not name:
                # Default to folder name if not provided.
                name = base.name

            def _truthy(v):
                return str(v).strip().lower() in ("true", "1", "yes", "on")

            # Mandatory: frontmatter `mandatory:`/`required:` or legacy [REQUIRED] marker.
            is_required = (
                _truthy(fm.get("mandatory", fm.get("required", "")))
                or "[REQUIRED]" in desc.upper()
                or "REQUIRED ENTRY POINT" in desc.upper()
            )
            # Enabled by default; `enabled: false` turns the skill off.
            enabled = True
            if "enabled" in fm:
                enabled = _truthy(fm.get("enabled"))
            if _truthy(fm.get("disabled", "")):
                enabled = False

            # Cross-skill dependencies pulled in when this skill loads.
            req = fm.get("requires") or fm.get("uses") or []
            if isinstance(req, str):
                requires = tuple(x.strip() for x in req.split(",") if x.strip())
            elif isinstance(req, list):
                requires = tuple(str(x).strip() for x in req if str(x).strip())
            else:
                requires = ()

            triggers = _extract_triggers(desc)

            skills.append(
                SkillDef(
                    name=name,
                    description=desc or f"Skill from {base}",
                    allowed_tools=allowed_tools,
                    base_path=base,
                    location=location,
                    is_required=is_required,
                    triggers=triggers,
                    enabled=enabled,
                    requires=requires,
                    has_knowledge=(base / "knowledge").is_dir(),
                )
            )
        except Exception:
            continue
    return skills


def as_tool_resources(skills: list[SkillDef]) -> dict[str, Any]:
    return {
        "skill": {
            "skills": [
                {
                    "name": s.name,
                    "description": s.description,
                    "location": s.location,
                    "base_path": str(s.base_path),
                }
                for s in skills
            ]
        }
    }
