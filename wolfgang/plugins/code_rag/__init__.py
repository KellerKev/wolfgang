"""Codebase RAG plugin — semantic code retrieval so the agent fetches relevant
snippets instead of dumping whole files into context.

Bundled and default-on; droppable. Reuses wolfgang's embedding resolver + zettel
vector store (see index.py) and contributes via the plugin host: a `code_search`
tool, a post-tool hook that keeps the index fresh on write/edit, a prompt fragment
that steers the model to retrieve before reading, and `/index` + `/rag` commands.
"""
from __future__ import annotations

import logging

log = logging.getLogger("wolfgang")


def available() -> bool:
    from wolfgang.plugins.code_rag import index
    return index.available()


def _enabled() -> bool:
    from wolfgang import app
    try:
        cfg = app.load_wolfgang_config().get("code_rag", {}) or {}
    except Exception:
        cfg = {}
    return bool(cfg.get("enabled", True))


def _set_enabled(on: bool) -> None:
    from wolfgang import app
    cfg = app.load_wolfgang_config()
    cfg.setdefault("code_rag", {})["enabled"] = bool(on)
    app.save_wolfgang_config(cfg)


def _format_hits(query, hits) -> str:
    if not hits:
        return f"(no code matches for {query!r} — try /index to (re)build, or use grep for exact strings)"
    out = [f"Top {len(hits)} code matches for {query!r}:"]
    for h in hits:
        loc = f"{h['path']}:{h['lines']}" if h.get("lines") else h.get("path", "?")
        body = h.get("content", "")
        # content already carries a "# path:lines" header; show it as a fenced block.
        out.append(f"\n— {loc}  (score {h.get('score', 0):.2f})\n```\n{body}\n```")
    return "\n".join(out)


def code_search(args) -> str:
    """Semantic search over the codebase index."""
    from wolfgang.plugins.code_rag import index
    if not _enabled():
        return "error: code_rag is disabled (enable with /rag on)"
    if not index.available():
        return "error: code search unavailable (the memory/zettel backend is not installed)"
    query = str(args.get("query") or args.get("q") or "").strip()
    if not query:
        return "error: 'query' is required"
    try:
        k = int(args.get("k") or 8)
    except Exception:
        k = 8
    try:
        hits = index.search(query, k=max(1, min(k, 20)))
    except Exception as e:
        return f"error: code search failed: {e}"
    return _format_hits(query, hits)


def _post_tool(local_name, args):
    """Keep the index fresh after the agent changes a file."""
    if not _enabled():
        return
    if local_name in ("write", "edit") and isinstance(args, dict) and args.get("path"):
        try:
            from wolfgang.plugins.code_rag import index
            index.refresh_file(path=args["path"])
        except Exception:
            pass


def _prompt_fragment() -> str:
    if not _enabled() or not available():
        return ""
    return (
        "Codebase retrieval: a `code_search` tool does semantic search over this "
        "project's code. Prefer it for conceptual lookups (\"where is X handled\", "
        "\"what implements Y\") instead of reading whole files; use `grep` for exact "
        "strings/symbols. Read only the specific files/ranges the search points to."
    )


def _cmd_index(args, ctx):
    from wolfgang.plugins.code_rag import index
    if not index.available():
        ctx.status("code search unavailable (memory/zettel backend not installed)", "error")
        return
    sub = (args or "").strip().lower()
    if sub == "status":
        s = index.status()
        ctx.status(f"code index: {s['files']} files · {s['chunks']} chunks · "
                   f"{s['backend']} · {s['dir']}", "")
        return
    ctx.status("Indexing codebase…", "")
    res = index.build(rebuild=True)
    ctx.status(f"✓ Indexed {res['files']} files / {res['chunks']} chunks", "success")


def _cmd_rag(args, ctx):
    sub = (args or "").strip().lower()
    if sub in ("on", "off"):
        _set_enabled(sub == "on")
        ctx.status(f"✓ code_rag {sub}", "success")
    else:
        ctx.status(f"code_rag is {'on' if _enabled() else 'off'}  (usage: /rag on|off)", "")


def register(host=None) -> None:
    if host is None or not hasattr(host, "add_tool"):
        return
    if not available():
        log.info("code_rag: memory/zettel backend unavailable — code search not registered")
        return
    host.add_tool(
        "code_search",
        "Semantic search over the project's codebase index. Use for conceptual "
        "lookups ('where is retry handled', 'what builds the request payload') to "
        "find the relevant files/lines instead of reading whole files. Returns "
        "ranked code chunks with their file:line locations.",
        {"query": "string", "k": "integer?"},
        code_search,
    )
    host.add_post_tool_hook(_post_tool)
    if hasattr(host, "add_prompt_fragment_provider"):
        host.add_prompt_fragment_provider(_prompt_fragment)
    if hasattr(host, "add_cli_command"):
        host.add_cli_command("index", _cmd_index, help="(re)build the codebase index; /index status")
        host.add_cli_command("rag", _cmd_rag, help="toggle codebase retrieval: /rag on|off")
