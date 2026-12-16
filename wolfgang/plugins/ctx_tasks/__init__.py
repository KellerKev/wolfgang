from __future__ import annotations

import json
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


# Persistence location (kept lightweight; avoids depending on app.py imports).
_DEFAULT_HOME = Path("~/.wolfgang").expanduser()
_TASKS_PATH = Path(
    str(Path((__import__("os").environ.get("WOLFGANG_HOME") or _DEFAULT_HOME)).expanduser())
) / "tasks.json"

_LOCK = threading.Lock()


def _now_iso() -> str:
    # Avoid datetime import overhead in hot paths.
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


@dataclass
class Step:
    id: str
    text: str
    done: bool = False


@dataclass
class Task:
    id: str
    subject: str
    description: str = ""
    status: str = "pending"  # pending|in_progress|done|deleted
    active_form: Any | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    steps: list[Step] = field(default_factory=list)
    created_at: str = field(default_factory=_now_iso)
    updated_at: str | None = None


def _load_all() -> dict[str, Any]:
    try:
        if not _TASKS_PATH.is_file():
            return {"task_counter": 0, "tasks": {}}
        raw = json.loads(_TASKS_PATH.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return {"task_counter": 0, "tasks": {}}
        raw.setdefault("task_counter", 0)
        raw.setdefault("tasks", {})
        if not isinstance(raw.get("tasks"), dict):
            raw["tasks"] = {}
        return raw
    except Exception:
        return {"task_counter": 0, "tasks": {}}


def _save_all(state: dict[str, Any]) -> None:
    _TASKS_PATH.parent.mkdir(parents=True, exist_ok=True)
    _TASKS_PATH.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


_TODO_STATES = ("pending", "in_progress", "done")


def _project_key() -> str:
    """Todos belong to the project folder Wolfgang works in (its current directory)."""
    import os
    try:
        return os.path.realpath(os.getcwd())
    except OSError:
        return ""


def todo_write(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Replace the whole todo list. Each item:
    {content, status: pending|in_progress|done, activeForm?}. Returns the
    normalized list."""
    norm: list[dict[str, Any]] = []
    for it in items or []:
        if not isinstance(it, dict):
            continue
        content = str(it.get("content") or it.get("text") or "").strip()
        if not content:
            continue
        status = str(it.get("status") or "pending").strip().lower()
        if status in ("completed", "complete"):
            status = "done"
        if status in ("cancelled", "canceled"):
            status = "done"
        if status not in _TODO_STATES:
            status = "pending"
        norm.append({
            "content": content,
            "status": status,
            "activeForm": str(it.get("activeForm") or ""),
        })
    with _LOCK:
        state = _load_all()
        state.pop("todos", None)        # the single list of 0.1.x, shared by every project
        by_project = state.get("todos_by_project")
        if not isinstance(by_project, dict):
            by_project = state["todos_by_project"] = {}
        if norm:
            by_project[_project_key()] = norm
        else:
            by_project.pop(_project_key(), None)
        _save_all(state)
    return norm


def todo_list() -> list[dict[str, Any]]:
    """Return the current project's todo list."""
    with _LOCK:
        by_project = _load_all().get("todos_by_project")
    todos = by_project.get(_project_key()) if isinstance(by_project, dict) else None
    return todos if isinstance(todos, list) else []


def _task_from_dict(d: dict[str, Any]) -> Task:
    steps: list[Step] = []
    raw_steps = d.get("steps")
    if isinstance(raw_steps, list):
        for rec in raw_steps:
            if not isinstance(rec, dict):
                continue
            sid = str(rec.get("id") or "")
            txt = str(rec.get("text") or "")
            if not sid or not txt:
                continue
            steps.append(Step(id=sid, text=txt, done=bool(rec.get("done"))))
    return Task(
        id=str(d.get("id") or ""),
        subject=str(d.get("subject") or "Untitled"),
        description=str(d.get("description") or ""),
        status=str(d.get("status") or "pending"),
        active_form=d.get("active_form"),
        metadata=d.get("metadata") if isinstance(d.get("metadata"), dict) else {},
        steps=steps,
        created_at=str(d.get("created_at") or _now_iso()),
        updated_at=(str(d.get("updated_at")) if d.get("updated_at") else None),
    )


def _task_to_dict(t: Task) -> dict[str, Any]:
    d = asdict(t)
    d["steps"] = [asdict(s) for s in t.steps]
    return d


def task_create(*, subject: str, description: str, active_form=None, metadata=None) -> dict[str, Any]:
    with _LOCK:
        state = _load_all()
        counter = int(state.get("task_counter") or 0) + 1
        state["task_counter"] = counter
        task_id = f"task_{counter}"

        t = Task(
            id=task_id,
            subject=subject or "Untitled",
            description=description or "",
            status="pending",
            active_form=active_form,
            metadata=(metadata if isinstance(metadata, dict) else {}),
        )

        state["tasks"][task_id] = _task_to_dict(t)
        _save_all(state)
        return state["tasks"][task_id]


def task_list() -> list[dict[str, Any]]:
    with _LOCK:
        state = _load_all()
        tasks = []
        for _tid, rec in state.get("tasks", {}).items():
            if isinstance(rec, dict) and rec.get("status") != "deleted":
                tasks.append(rec)
        # Stable ordering by numeric counter suffix, then created_at.
        def _key(d: dict[str, Any]) -> tuple[int, str]:
            tid = str(d.get("id") or "")
            try:
                n = int(tid.split("_", 1)[1])
            except Exception:
                n = 10**12
            return (n, str(d.get("created_at") or ""))

        tasks.sort(key=_key)
        return tasks


def task_get(*, task_id: str) -> dict[str, Any] | None:
    with _LOCK:
        state = _load_all()
        rec = state.get("tasks", {}).get(task_id)
        return rec if isinstance(rec, dict) else None


def task_update(
    *,
    task_id: str,
    status: str | None = None,
    subject: str | None = None,
    description: str | None = None,
    active_form=None,
    metadata=None,
) -> dict[str, Any] | None:
    with _LOCK:
        state = _load_all()
        rec = state.get("tasks", {}).get(task_id)
        if not isinstance(rec, dict):
            return None

        t = _task_from_dict(rec)
        if status:
            t.status = status
        if subject:
            t.subject = subject
        if description is not None:
            t.description = description
        if active_form is not None:
            t.active_form = active_form
        if isinstance(metadata, dict) and metadata:
            t.metadata.update(metadata)

        t.updated_at = _now_iso()
        state["tasks"][task_id] = _task_to_dict(t)
        _save_all(state)
        return state["tasks"][task_id]


def task_step_add(*, task_id: str, text: str) -> dict[str, Any] | None:
    """Append a step to a task."""
    if not text:
        return None
    with _LOCK:
        state = _load_all()
        rec = state.get("tasks", {}).get(task_id)
        if not isinstance(rec, dict):
            return None
        t = _task_from_dict(rec)
        next_n = len(t.steps) + 1
        sid = f"step_{next_n}"
        t.steps.append(Step(id=sid, text=text, done=False))
        t.updated_at = _now_iso()
        state["tasks"][task_id] = _task_to_dict(t)
        _save_all(state)
        return state["tasks"][task_id]


def task_step_done(*, task_id: str, step_id: str) -> dict[str, Any] | None:
    """Mark a step as done."""
    if not step_id:
        return None
    with _LOCK:
        state = _load_all()
        rec = state.get("tasks", {}).get(task_id)
        if not isinstance(rec, dict):
            return None
        t = _task_from_dict(rec)
        found = False
        for s in t.steps:
            if s.id == step_id:
                s.done = True
                found = True
                break
        if not found:
            return None
        t.updated_at = _now_iso()
        state["tasks"][task_id] = _task_to_dict(t)
        _save_all(state)
        return state["tasks"][task_id]
