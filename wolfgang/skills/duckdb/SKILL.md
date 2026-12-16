---
name: duckdb
description: >-
  Write effective DuckDB SQL to query lakehouses, files, and databases through lakesh.
  Use for DuckDB idioms — reading Parquet/CSV/JSON, ATTACH'd databases, SHOW ALL TABLES,
  DESCRIBE, aggregation, and analytics functions. Triggers: duckdb, parquet, read_parquet,
  csv, analytics SQL, window function, "query this file".
allowed-tools:
  - lakesh_query
  - lakesh_profiles
  - recall
  - read
---

# DuckDB SQL (the engine under lakesh)

lakesh executes **DuckDB SQL**. DuckDB is an in-process analytical database that reads
Parquet/CSV/JSON directly, attaches Iceberg/DuckLake catalogs and external databases
(Postgres/MySQL/SQLite), and has a rich analytics dialect. When you query through
`lakesh_query`, you're writing DuckDB SQL against whatever the profile attached.

## High-value idioms

- **Discover**: `SHOW ALL TABLES`; `DESCRIBE <tbl>`; `DESCRIBE SELECT … ` (shape of a
  query); `SUMMARIZE <tbl>` (per-column stats, min/max/approx_unique/null%).
- **Files** (when the profile/extensions allow): `SELECT * FROM
  read_parquet('s3://bucket/path/*.parquet')`, `read_csv('…', header=true)`,
  `read_json_auto('…')`. Globs and Hive-partitioned paths work.
- **Cheap counts/shape**: `SELECT count(*) FROM t` (never `SELECT *` to count);
  `USING SAMPLE 1%` for a quick peek at big tables.
- **Analytics**: full window functions (`OVER (PARTITION BY … ORDER BY …)`),
  `QUALIFY` to filter window results, `GROUP BY ALL`, `SELECT * EXCLUDE (col)`,
  `SELECT * REPLACE (expr AS col)`, `LIST`/`STRUCT`/`MAP` types and `UNNEST`.
- **Single statement**: connections are stateless per `lakesh_query` call — compose
  with `WITH cte AS (…)` rather than relying on temp tables persisting.

## Good habits

- Push work into SQL: filter, aggregate, and `LIMIT` server-side; don't pull raw rows to
  count or filter in your head.
- Project only needed columns (DuckDB does projection/predicate pushdown on Parquet/Iceberg).
- Qualify catalog names (`ice.ns.tbl`, `lake.ns.tbl`); use `DESCRIBE` before trusting columns.
- Result rows come back as JSON `{col: value}`; `BLOB`/`bytes` are hex-encoded, dates/decimals
  are stringified.

For Iceberg/DuckLake specifics (snapshots, ATTACH strings, metadata), see the `iceberg`
and `ducklake` skills or `recall(scope="skill:duckdb", …)`.
