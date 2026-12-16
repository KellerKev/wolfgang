---
name: lakesh
description: >-
  Query lakehouses and databases through lakesh — DuckDB-powered SQL over Iceberg
  REST catalogs, DuckLake metastores, and ordinary files/databases. Use when the
  user wants to explore catalogs, list/describe tables, or run read-only SQL against
  a data lake or warehouse. Triggers: lakehouse, iceberg, ducklake, duckdb, catalog,
  namespace, parquet, "query the data", "what tables".
allowed-tools:
  - lakesh_query
  - lakesh_profiles
  - recall
  - read
  - bash
requires:
  - duckdb
  - iceberg
  - ducklake
---

# lakesh — query lakehouses & databases

Wolfgang ships two native tools backed by [lakesh](https://github.com/KellerKev/lakesh):

- **`lakesh_profiles`** — list configured catalog profiles (name, type, default catalog).
- **`lakesh_query`** — run **read-only** SQL against a profile. Returns JSON
  `{profile, catalog, columns, rows, row_count, truncated_at}`.

lakesh is a thin layer over DuckDB's `iceberg` and `ducklake` extensions, so the
SQL you write is **DuckDB SQL**. Tables are addressed as
`<catalog>.<namespace>.<table>`, where `<catalog>` is `ice` for Iceberg REST
profiles or the profile's `catalog` (default `lake`) for DuckLake.

Because it's DuckDB underneath, `lakesh_query` can also read **CSV/JSON/Parquet files and
URLs** (`read_csv('https://…')`, `read_json_auto`, `read_parquet`). Such a query is never
covered by the user's approval of a profile: the user is asked for that exact query, and a
private session or read-only mode refuses it. Prefer catalog tables; read a file or URL only
when the user asked for it. See the `duckdb` skill's knowledge for the syntax.

## Workflow

1. **Discover catalogs.** Call `lakesh_profiles` first to see what's queryable and
   which is the default. If none are configured, tell the user to create
   `~/.config/lakesh/config.toml` (or set `[lakesh] config_path`) — see the iceberg
   and ducklake skills for profile examples.
2. **Find tables.** You usually don't need to guess names:
   - `SHOW ALL TABLES` — every table across attached catalogs (schema, name, types).
   - `SELECT table_schema, table_name FROM information_schema.tables` — filterable.
   - `DESCRIBE ice.<namespace>.<table>` — columns + types for one table.
3. **Query.** Write a `SELECT` (or `WITH`/`SHOW`/`DESCRIBE`/`EXPLAIN`). Pass
   `profile` only to override the default; pass `limit` to cap rows. Prefer
   pushing filters/aggregations into SQL over fetching raw rows.
4. **Read results.** The JSON has `columns` + `rows` (list of `{col: value}`),
   `row_count`, and `truncated_at` (non-null means you hit the row cap — refine
   with `WHERE`/`LIMIT`/aggregation rather than raising the cap blindly).

## Rules

- **One statement, read-only by default.** Writes/DDL (`INSERT`/`UPDATE`/`DELETE`/`CREATE`/`DROP`/…)
  are rejected unless the user set `[lakesh] allow_writes = true`. Don't try to
  smuggle writes through CTEs — if the user needs a write, say so and let them enable it.
- **Qualify names** with the catalog: `ice.sales.orders`, not bare `orders`.
- **Be economical**: aggregate/limit in SQL; don't `SELECT *` huge tables to count rows —
  use `COUNT(*)`. For exploration, `LIMIT 20` is plenty.
- The tool opens a fresh DuckDB connection per call (stateless) — temp tables/`SET`s
  don't persist between calls. Put everything in one statement (use `WITH`).

## CLI (optional)

If a task needs the shell, the same engine is available as `lakesh exec -p <profile>
-f json -q '<SQL>'` (via the `bash` tool). The native `lakesh_query` tool is preferred
for normal queries — it's in-process and read-only-gated.

For Iceberg-specific tricks (snapshots/time-travel, metadata), DuckDB SQL idioms, and
DuckLake specifics, recall the bundled knowledge: `recall(scope="skill:lakesh", ...)`,
or load the `iceberg`, `duckdb`, and `ducklake` skills (auto-loaded as requirements).
