# Knowledge: DuckDB SQL idioms

---
domain: duckdb
relates-to: [lakesh, iceberg, ducklake]
---

## Entry: Explore a table cheaply

```yaml
id: explore-cheap
importance: 0.9
tags: [duckdb, discovery, summarize, describe]
connects-to: [friendly-star]
```

- `DESCRIBE <tbl>` — columns, types, nullability.
- `SUMMARIZE <tbl>` — per-column min/max/avg/approx_unique/null_percentage/count. One
  call tells you cardinality and ranges without scanning into your context.
- `SELECT * FROM <tbl> USING SAMPLE 10 ROWS` — a quick peek.
- `SELECT count(*) FROM <tbl>` — never `SELECT *` then count rows client-side.

## Entry: read_parquet / read_csv / read_json

```yaml
id: file-readers
importance: 0.85
tags: [duckdb, parquet, csv, json, files, glob]
connects-to: []
```

DuckDB queries files directly: `read_parquet('path|s3://…/*.parquet')`,
`read_csv('f.csv', header=true, sample_size=-1)`, `read_json_auto('f.json')`. Globs and
Hive partitioning (`.../year=2024/...`) are supported and the partition columns become
query columns. Object-store paths need the relevant credentials/extension (lakesh wires
`httpfs` + S3 secrets per profile).

## Entry: Friendly projection — EXCLUDE / REPLACE / COLUMNS

```yaml
id: friendly-star
importance: 0.75
tags: [duckdb, projection, ergonomics]
connects-to: [explore-cheap]
```

- `SELECT * EXCLUDE (big_blob, internal_id) FROM t` — everything but a few columns.
- `SELECT * REPLACE (lower(email) AS email) FROM t` — transform one column in place.
- `SELECT COLUMNS('sales_.*') FROM t` — regex column selection.
- `GROUP BY ALL` / `ORDER BY ALL` — group/order by every non-aggregated/selected column
  without re-listing them.

## Entry: Window functions + QUALIFY

```yaml
id: window-qualify
importance: 0.8
tags: [duckdb, window, qualify, analytics]
connects-to: []
```

Filter on a window result without a subquery using `QUALIFY`:
`SELECT *, row_number() OVER (PARTITION BY user_id ORDER BY ts DESC) AS rn FROM events
QUALIFY rn = 1` → latest row per user. Standard frames apply
(`ROWS BETWEEN … PRECEDING AND CURRENT ROW`). Great for dedup, top-N-per-group, running totals.

## Entry: Query CSV / JSON / Parquet over HTTP(S)

```yaml
id: http-files
importance: 0.9
tags: [duckdb, httpfs, http, url, csv, json, parquet, remote]
connects-to: [file-readers]
```

DuckDB's `httpfs` extension (lakesh loads it per profile) reads files straight off a
URL — no download step. Just point the reader at `https://…`:
`SELECT * FROM read_csv('https://example.com/data.csv', header=true)`,
`read_json_auto('https://api.example.com/items.json')`,
`read_parquet('https://host/part-*.parquet')`. Globs, gzip, and range requests work, so
you can `SELECT count(*)`/aggregate a remote file without pulling the whole thing. Treat
it like any table: filter and project in SQL. Through `lakesh_query`, a query that reads a
file or URL needs the user's approval for that exact query (a private session refuses it).

## Entry: Attach OLTP databases (Postgres / MySQL / SQLite)

```yaml
id: attach-oltp
importance: 0.85
tags: [duckdb, attach, postgres, mysql, sqlite, oltp, databases]
connects-to: [http-files]
```

DuckDB can attach live operational databases and query them with the same SQL engine:
`ATTACH 'postgres:dbname=app host=… user=…' AS pg (TYPE postgres)`,
`ATTACH 'mysql:host=… user=… database=app' AS my (TYPE mysql)`,
`ATTACH 'app.sqlite' AS lite (TYPE sqlite)`. Then read as `pg.public.users`,
`lite.main.orders`, etc., and even join an OLTP table against a lakehouse/Parquet table
in one query. `ATTACH` is not a read, so `lakesh_query` refuses it unless `[lakesh]
allow_writes` is on; use the `lakesh` CLI or a lakesh profile for such databases.

## Entry: Stateless connection — compose with WITH

```yaml
id: stateless-cte
importance: 0.75
tags: [duckdb, lakesh, cte, session]
connects-to: []
```

Through `lakesh_query` each call is a fresh connection — no temp tables, `SET`, or prepared
state survive. Build multi-step logic as one statement: `WITH a AS (…), b AS (… FROM a …)
SELECT … FROM b`. If you truly need persistent state, that's the `lakesh` REPL/CLI, not the
read-only tool.
