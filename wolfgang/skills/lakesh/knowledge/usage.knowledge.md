# Knowledge: lakesh usage

---
domain: lakesh
relates-to: [duckdb, iceberg, ducklake]
---

## Entry: Catalog addressing (ice vs lake)

```yaml
id: catalog-addressing
importance: 0.95
tags: [lakesh, naming, catalog, namespace]
connects-to: [discover-tables]
```

Tables are `<catalog>.<namespace>.<table>`. The catalog alias is **`ice`** for
Iceberg REST profiles and the profile's **`catalog`** value (default **`lake`**) for
DuckLake profiles — `lakesh_profiles` reports the alias per profile. Always qualify:
`ice.sales.orders`, `lake.analytics.events`. A bare `orders` only works if a default
catalog/schema is set, which it usually isn't.

## Entry: Discover tables without guessing

```yaml
id: discover-tables
importance: 0.9
tags: [lakesh, discovery, schema, information_schema]
connects-to: [catalog-addressing]
```

- `SHOW ALL TABLES` → one row per table across attached catalogs (database, schema,
  name, column_names, column_types). Best first look.
- `SELECT table_schema, table_name FROM information_schema.tables ORDER BY 1,2`.
- `DESCRIBE ice.<ns>.<table>` or `DESCRIBE SELECT * FROM ice.<ns>.<table>` → columns,
  types, nullability. Prefer these over `SELECT *` to learn shape cheaply.

## Entry: Read-only gate

```yaml
id: read-only
importance: 0.85
tags: [lakesh, safety, read-only, writes]
connects-to: []
```

`lakesh_query` allows exactly one statement, and only one that reads (`SELECT / SHOW /
DESCRIBE / WITH / EXPLAIN / VALUES`, catalog `PRAGMA`s), as DuckDB's parser reads it. Everything else (INSERT/UPDATE/DELETE/CREATE/DROP/
ALTER/CALL) is rejected with `error: non-read-only SQL rejected …` unless the user set
`[lakesh] allow_writes = true` in `~/.wolfgang/config.toml`. Don't attempt to bypass
it; surface the flag to the user instead.

## Entry: Stateless connections — one statement per call

```yaml
id: stateless
importance: 0.8
tags: [lakesh, duckdb, session, cte]
connects-to: []
```

Each `lakesh_query` opens and closes a fresh DuckDB connection. Temp tables, `SET`,
`CREATE TEMP`, and prepared state do **not** carry to the next call. Compose multi-step
logic into a single statement with `WITH cte AS (...) SELECT ...`. The `limit` arg caps
rows (hard cap 10000); `truncated_at` in the result is non-null when you hit it.

## Entry: Configuring profiles

```yaml
id: config
importance: 0.75
tags: [lakesh, config, profiles, toml]
connects-to: [catalog-addressing]
```

lakesh reads `~/.config/lakesh/config.toml` (or `$LAKESH_CONFIG`, or Wolfgang's
`[lakesh] config_path`). Each `[profiles.<name>]` is either an Iceberg REST endpoint
(`uri` + `warehouse` + `[…s3]`) or a DuckLake metastore (`type="ducklake"` +
`postgres_dsn` + `data_path`). A top-level `default = "<name>"` picks the default.
`lakesh config init` writes a starter file. Wolfgang's `[lakesh] default_profile`
overrides which profile `lakesh_query` uses when none is passed.
