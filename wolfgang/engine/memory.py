"""Three-tier memory (global / project / auto), extracted from app.py.

Functions take the wolfgang home dir explicitly so app.py can keep thin
wrappers that pass its (test/proxy-patchable) WOLFGANG_HOME, and so this module
has no dependency back on app.
"""
from __future__ import annotations

from pathlib import Path

AUTO_MEMORY_MAX_LINES = 200  # only the first N lines of auto memory are loaded


def _paths(home: Path):
    home = Path(home)
    return home / "MEMORY.md", home / "memory", home / "memory" / "MEMORY.md"


def _read_memory_file(path: Path, max_lines: int = 0) -> str:
    try:
        if not path.exists():
            return ""
        text = path.read_text(encoding="utf-8").strip()
        if max_lines and text:
            lines = text.splitlines()
            if len(lines) > max_lines:
                text = "\n".join(lines[:max_lines]) + f"\n... (truncated at {max_lines} lines)"
        return text
    except Exception:
        return ""


def load_memory(home: Path, cwd: Path | None = None, *, include_auto: bool = True) -> str:
    """Combine memory tiers for system-prompt injection.

    When a graph backend is active the caller sets include_auto=False so the
    always-injected text stays small (pinned instructions/preferences) and the
    accumulated auto-memory is retrieved on demand from the graph instead.
    """
    global_file, _mem_dir, auto_file = _paths(home)
    cwd = Path(cwd) if cwd else Path.cwd()
    sections: list[str] = []

    global_mem = _read_memory_file(global_file)
    if global_mem:
        sections.append(f"## User Memory (~/.wolfgang/MEMORY.md)\n{global_mem}")

    project_mem = _read_memory_file(cwd / "WOLFGANG.md")
    if project_mem:
        sections.append(f"## Project Instructions (WOLFGANG.md)\n{project_mem}")

    if include_auto:
        auto_mem = _read_memory_file(auto_file, max_lines=AUTO_MEMORY_MAX_LINES)
        if auto_mem:
            sections.append(f"## Auto Memory\n{auto_mem}")

    return "\n\n".join(sections) if sections else ""


def iter_flat_notes(home: Path) -> list[tuple[str, float]]:
    """Yield (note, importance) from the flat global + auto memory files — used
    to migrate legacy flat memory into the graph backend once."""
    global_file, _mem_dir, auto_file = _paths(home)
    notes: list[tuple[str, float]] = []
    for f, imp in ((global_file, 0.7), (auto_file, 0.5)):
        try:
            if f.exists():
                for line in f.read_text(encoding="utf-8").splitlines():
                    s = line.strip().lstrip("-*").strip()
                    if len(s) > 3 and not s.startswith("#"):
                        notes.append((s, imp))
        except Exception:
            continue
    return notes


def memory_add(home: Path, text: str) -> str:
    _global, mem_dir, auto_file = _paths(home)
    try:
        mem_dir.mkdir(parents=True, exist_ok=True)
        with open(auto_file, "a", encoding="utf-8") as f:
            f.write(f"\n- {text}\n")
        return f"Added to {auto_file}"
    except Exception as e:
        return f"Failed to write memory: {e}"


def memory_status(home: Path, cwd: Path | None = None) -> str:
    global_file, mem_dir, auto_file = _paths(home)
    cwd = Path(cwd) if cwd else Path.cwd()
    lines: list[str] = []
    for label, path in (("Global", global_file), ("Project", cwd / "WOLFGANG.md"), ("Auto", auto_file)):
        if path.exists():
            size = path.stat().st_size
            line_count = path.read_text(encoding="utf-8").count("\n") + 1
            lines.append(f"  {label}: {path}  ({line_count} lines, {size} bytes)")
        else:
            lines.append(f"  {label}: {path}  (not found)")

    if mem_dir.exists():
        extras = [f for f in mem_dir.iterdir() if f.name != "MEMORY.md" and f.suffix == ".md"]
        if extras:
            lines.append(f"\n  Auto memory topics ({mem_dir}):")
            for f in sorted(extras):
                lines.append(f"    {f.name}  ({f.stat().st_size} bytes)")

    return "\n".join(lines) if lines else "No memory files found."


def init_project(cwd: Path | None = None) -> str:
    """Prompt for the LLM to analyze the project and create/improve WOLFGANG.md."""
    project_file = (Path(cwd) if cwd else Path.cwd()) / "WOLFGANG.md"
    if project_file.exists():
        existing = project_file.read_text(encoding="utf-8").strip()
        return (
            "Please review and improve the existing WOLFGANG.md for this project. "
            "Scan the codebase for anything that's missing or outdated: build commands, "
            "architecture, conventions, testing instructions. Suggest concrete edits.\n\n"
            f"Current WOLFGANG.md:\n```\n{existing}\n```"
        )
    return (
        "Please analyze this codebase and create an WOLFGANG.md file in the project root. "
        "WOLFGANG.md gives future sessions persistent context about this project.\n\n"
        "What to include:\n"
        "1. Commands commonly used: how to build, lint, test, run. Include how to run a single test.\n"
        "2. High-level code architecture and structure — the 'big picture' that requires reading "
        "multiple files to understand.\n"
        "3. Key conventions, patterns, or gotchas specific to this project.\n\n"
        "What NOT to include:\n"
        "- Obvious info that can be discovered from file names or package.json/pyproject.toml\n"
        "- Generic development practices (write tests, use good names, etc.)\n"
        "- Every file or component — focus on what's non-obvious\n\n"
        "Keep it under 200 lines. Use the glob, read, and bash tools to explore, "
        "then use the write tool to create WOLFGANG.md."
    )
