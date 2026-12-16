"""Optional native lakehouse/database query tool for Wolfgang, backed by lakesh.

lakesh (github.com/KellerKev/lakesh) is a DuckDB-powered SQL layer over Iceberg REST
catalogs, DuckLake metastores, and — via DuckDB — ordinary databases and files. This
module wraps its in-process Python API as a **read-only-by-default** Wolfgang tool.

Everything is import-guarded and config-gated: if lakesh isn't installed (or the tool
is disabled via `[lakesh] enabled = false`), Wolfgang runs fine without it — the tool
simply doesn't appear and the handlers return a clear error.

What a query may do, in three layers:

1. **One read statement.** DuckDB's own parser reads the SQL: exactly one statement, and
   (unless `[lakesh] allow_writes = true`) a SELECT, SHOW, DESCRIBE, VALUES, EXPLAIN or a
   catalog PRAGMA. `SELECT 1; COPY …` is refused, not just its first keyword checked.
2. **No files or URLs without the user.** A table function that reads a path or URL
   (`read_text`, `read_csv`, `read_parquet`, `glob`, `iceberg_scan`, `query`, …: anything not
   on a short list of catalog functions) or a path used as a table (`FROM '/etc/passwd'`,
   `FROM 'https://…'`) makes `file_access` non-empty. The app then asks for that exact query
   (never as a standing grant) and refuses it in read-only mode and in a private session.
3. **The engine is locked down.** Unless the user approved the query's file access, local
   file access is switched off after the catalog is attached (`disabled_filesystems`, or for a
   catalog whose data lives on local disk `enable_external_access = false` limited to its data
   path), and the configuration is locked so the query cannot switch it back.
"""
from __future__ import annotations

import importlib.util
import json
import logging
import re
from pathlib import Path
from typing import Optional

log = logging.getLogger("wolfgang")

# Detect availability WITHOUT importing the package — lakesh pulls in duckdb, a
# multi-second import we keep out of the startup path. find_spec only locates it;
# the real import is deferred to the first query.
try:
    HAS_LAKESH = importlib.util.find_spec("lakesh") is not None
except Exception:  # pragma: no cover
    HAS_LAKESH = False

# Leading keywords of a read (the first, cheap check; the parser decides in `check_sql`).
_READ_ONLY = re.compile(
    r"^\s*(select|show|describe|desc|with|explain|pragma|values|from|summarize)\b", re.IGNORECASE
)
# Table functions that read only the attached catalogs or generate values. Every other table
# function may read a path or a URL (read_*, *_scan, glob, sniff_csv, parquet_*, iceberg_*,
# query, query_table, postgres_query, …) and counts as file access.
_CATALOG_TABLE_FUNCTIONS = {
    "range", "generate_series", "unnest", "repeat", "repeat_row", "test_all_types",
    "duckdb_columns", "duckdb_constraints", "duckdb_databases", "duckdb_dependencies",
    "duckdb_functions", "duckdb_indexes", "duckdb_keywords", "duckdb_schemas", "duckdb_sequences",
    "duckdb_tables", "duckdb_types", "duckdb_views", "pragma_table_info", "pragma_show",
    "pragma_storage_info", "pragma_database_size", "pragma_version", "pragma_platform",
    "show", "show_tables", "show_tables_expanded", "show_databases", "describe", "summary",
    "ducklake_snapshots", "ducklake_table_info", "ducklake_table_changes",
    "ducklake_table_insertions", "ducklake_table_deletions", "ducklake_list_files",
}
# PRAGMA statements that only describe the catalog (the parser cannot serialise PRAGMA).
_CATALOG_PRAGMAS = {"version", "platform", "show_tables", "show_tables_expanded", "show_databases",
                    "database_size", "table_info", "storage_info", "show", "database_list"}


def _statement(sql: str):
    """The single statement `sql` holds, as DuckDB parses it; ValueError otherwise."""
    import duckdb
    try:
        stmts = duckdb.extract_statements(sql)
    except duckdb.Error as e:
        raise ValueError(f"the SQL does not parse: {e}") from None
    if len(stmts) != 1:
        raise ValueError("one SQL statement at a time")
    return stmts[0]


def is_read_only(sql: str) -> bool:
    """True for exactly one statement that reads (SELECT, SHOW, DESCRIBE, VALUES, EXPLAIN,
    PRAGMA). Fails closed: SQL that does not parse, or several statements, is not read-only."""
    sql = (sql or "").strip().rstrip(";").strip()
    if not _READ_ONLY.match(sql.lstrip("(")):
        return False
    try:
        st = _statement(sql)
    except (ValueError, ImportError):
        return False
    return st.type.name in ("SELECT", "EXPLAIN", "PRAGMA")


def _walk_tree(node, functions: set, tables: list) -> None:
    if isinstance(node, dict):
        if node.get("type") == "TABLE_FUNCTION":
            fn = (node.get("function") or {}).get("function_name")
            if isinstance(fn, str):
                functions.add(fn.lower())
        if node.get("type") == "BASE_TABLE" and not node.get("catalog_name") and not node.get("schema_name"):
            tables.append(str(node.get("table_name") or ""))
        for v in node.values():
            _walk_tree(v, functions, tables)
    elif isinstance(node, list):
        for v in node:
            _walk_tree(v, functions, tables)


def file_access(sql: str) -> list[str]:
    """What in `sql` may read a local file or a URL: table functions not on the catalog list, a
    path or URL used as a table, or a statement the parser cannot show us. Empty = none."""
    sql = (sql or "").strip().rstrip(";").strip()
    try:
        st = _statement(sql)
    except (ValueError, ImportError) as e:
        return [str(e)]
    kind = st.type.name
    if kind == "PRAGMA" or (kind == "SELECT" and re.match(r"\s*pragma\b", sql, re.IGNORECASE)):
        m = re.match(r"\s*pragma\s+(\w+)\s*(?:\(\s*'?[\w.]*'?\s*\))?\s*$", sql, re.IGNORECASE)
        return [] if m and m.group(1).lower() in _CATALOG_PRAGMAS else ["a PRAGMA that is not a catalog listing"]
    inner = sql
    if kind == "EXPLAIN":
        inner = re.sub(r"^\s*explain\s+(analyze\s+)?", "", sql, flags=re.IGNORECASE)
    import duckdb
    try:
        con = duckdb.connect(":memory:")
        try:
            tree = json.loads(con.execute("SELECT json_serialize_sql(?)", [inner]).fetchone()[0])
        finally:
            con.close()
    except Exception as e:                       # pragma: no cover - duckdb without json
        return [f"the query could not be inspected ({e})"]
    if tree.get("error"):
        if kind == "SELECT" and re.match(r"\s*(show|describe|desc|summarize)\b", inner, re.IGNORECASE):
            return []                           # SHOW/DESCRIBE of a catalog object
        return ["a statement that cannot be inspected"]
    functions: set = set()
    tables: list = []
    _walk_tree(tree, functions, tables)
    found = [f"{f}()" for f in sorted(functions - _CATALOG_TABLE_FUNCTIONS)]
    found += [f"'{t}' as a table" for t in tables
              if any(c in t for c in "/\\:~.") or t.startswith(("http", "s3", "gs", "az", "hf"))]
    return found


def _dsn_host(dsn: str) -> str:
    """The host of a libpq DSN, key=value or URI form. '' for a Unix socket or none."""
    dsn = (dsn or "").strip()
    if "://" in dsn:
        from urllib.parse import urlsplit
        try:
            return urlsplit(dsn).hostname or ""
        except ValueError:
            return "?"
    m = re.search(r"(?:^|\s)(?:host|hostaddr)\s*=\s*'?([^'\s]+)", dsn)
    host = m.group(1) if m else ""
    return "" if host.startswith("/") else host


_PUBLIC_STORAGE = "object storage without an endpoint (the provider's public service)"


def profile_endpoints(prof) -> list[str]:
    """Every place a profile's queries reach: catalog, metadata database, object storage."""
    out = []
    kind = getattr(prof, "type", "")
    if kind == "ducklake":
        h = _dsn_host(getattr(prof, "postgres_dsn", ""))
        if h:
            out.append(h)
    else:
        out.append(getattr(prof, "uri", "") or "?")
    s3 = getattr(prof, "s3", None)
    endpoint = getattr(s3, "endpoint", None) if s3 is not None else None
    data = getattr(prof, "data_path", "") or ""
    if endpoint:
        out.append(endpoint)
    elif kind != "ducklake" or ("://" in data and not data.startswith("file://")):
        out.append(_PUBLIC_STORAGE)
    return out


def profile_is_local(prof) -> bool:
    """True when every endpoint of the profile is this machine or a private-network address."""
    try:
        from wolfgang.plugins.guardian.triage import endpoint_is_local
    except Exception:                            # pragma: no cover
        return False
    return all(e != _PUBLIC_STORAGE and endpoint_is_local(e) for e in profile_endpoints(prof))


def resolve_profile(profile: Optional[str], config_path: str = ""):
    """The lakesh profile a call would use, or None when the config cannot be read."""
    if not HAS_LAKESH:
        return None
    try:
        return _load_cfg(config_path).get(profile)
    except Exception:
        return None


def _local_data_dir(prof) -> str | None:
    data = getattr(prof, "data_path", "") or ""
    if getattr(prof, "type", "") != "ducklake" or not data or ("://" in data and not data.startswith("file://")):
        return None
    return str(Path(data.removeprefix("file://")).expanduser().absolute()).rstrip("/") + "/"


def _sql_str(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def harden(con, prof, allowed_paths=()) -> None:
    """After ATTACH: no local file access (or, for a catalog on local disk, only its data path and
    `allowed_paths`), then lock the configuration so the query cannot undo it."""
    local = _local_data_dir(prof)
    if local:
        dirs = [local] + [str(p) for p in allowed_paths or ()]
        con.execute("SET allowed_directories = [" + ", ".join(_sql_str(d) for d in dirs) + "]")
        con.execute("SET enable_external_access = false")
    else:
        con.execute("SET disabled_filesystems = 'LocalFileSystem'")
    con.execute("SET lock_configuration = true")


def _jsonable(v):
    if isinstance(v, (bytes, bytearray)):
        return v.hex()
    return v


def _err(msg: str) -> str:
    return f"error: {msg}"


def _profile_catalog(prof) -> str:
    """Catalog alias a profile attaches under, without importing duckdb."""
    return "ice" if getattr(prof, "type", "") == "iceberg-rest" else (getattr(prof, "catalog", "") or "lake")


def _load_cfg(config_path: str):
    from lakesh.config import load_config
    return load_config(Path(config_path).expanduser() if config_path else None)


def run_query(sql: str, *, profile: Optional[str] = None, limit: int = 1000,
              config_path: str = "", allow_writes: bool = False, allow_files: bool = False,
              harden_engine: bool = True, allowed_paths=()) -> str:
    """Run a read-only SQL query against a configured lakesh catalog and return JSON
    `{profile, catalog, columns, rows, row_count, truncated_at}` (or an `error:` string).

    Tables are addressable as `<catalog>.<namespace>.<table>` — `ice` for Iceberg REST
    profiles, the profile's `catalog` (default `lake`) for DuckLake.

    `allow_files` is set by the app only after the user approved this exact query's file or URL
    access; otherwise such a query is refused and the engine is locked down (`harden`).
    """
    if not HAS_LAKESH:
        return _err("lakesh not installed — `pixi add lakesh` (or set [lakesh] enabled = false)")
    sql = (sql or "").strip().rstrip(";").strip()
    if not sql:
        return _err("empty query")
    try:
        _statement(sql)
    except (ValueError, ImportError) as e:
        return _err(str(e))
    if not is_read_only(sql) and not allow_writes:
        return _err("non-read-only SQL rejected — read-only mode; set [lakesh] allow_writes = true to enable")
    reach = file_access(sql) if is_read_only(sql) else []
    if reach and not allow_files:
        return _err("this query reads files or URLs (" + ", ".join(reach[:5]) + "); it runs only "
                    "when the user approves that exact query")
    try:
        from lakesh.duck import connect, catalog_alias
    except Exception as e:  # pragma: no cover
        return _err(f"lakesh/duckdb import failed: {e}")
    try:
        cfg = _load_cfg(config_path)
        prof = cfg.get(profile)  # uses config `default` when profile is None
    except Exception as e:
        return _err(str(e))

    lim = max(1, min(int(limit or 1000), 10_000))
    con = None
    try:
        con = connect(prof)
        if harden_engine and not allow_files:
            harden(con, prof, allowed_paths)
        cur = con.execute(sql)
        columns = [d[0] for d in cur.description] if cur.description else []
        rows = cur.fetchmany(lim)
    except Exception as e:
        msg = str(e)
        if "disabled by configuration" in msg or "file system operations are disabled" in msg:
            msg += (" (Wolfgang switches DuckDB's local file access off after attaching the catalog: "
                    "for a catalog whose data is on this machine, add the directory to [lakesh] "
                    "allowed_paths; or set [lakesh] harden_engine = false)")
        return _err(msg)
    finally:
        if con is not None:
            try:
                con.close()
            except Exception:
                pass

    if not columns:
        return json.dumps({"ok": True, "rows": 0, "note": "no result set"})
    return json.dumps({
        "profile": prof.name,
        "catalog": catalog_alias(prof),
        "columns": columns,
        "rows": [{c: _jsonable(v) for c, v in zip(columns, row)} for row in rows],
        "row_count": len(rows),
        "truncated_at": lim if len(rows) >= lim else None,
    }, default=str)


def list_profiles(*, config_path: str = "") -> str:
    """Return JSON `[{name, type, default, catalog}]` for configured lakesh profiles."""
    if not HAS_LAKESH:
        return _err("lakesh not installed — `pixi add lakesh` (or set [lakesh] enabled = false)")
    try:
        cfg = _load_cfg(config_path)
    except Exception as e:
        return _err(str(e))
    out = [
        {"name": p.name, "type": p.type, "default": (name == cfg.default), "catalog": _profile_catalog(p)}
        for name, p in cfg.profiles.items()
    ]
    return json.dumps(out)
