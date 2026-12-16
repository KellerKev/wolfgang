# Knowledge: DuckLake

---
domain: ducklake
relates-to: [lakesh, duckdb]
---

## Entry: Metadata in SQL, data in Parquet

```yaml
id: two-halves
importance: 0.9
tags: [ducklake, metastore, postgres, parquet, architecture]
connects-to: [ducklake-addressing]
```

DuckLake splits a lakehouse into a **catalog database** (Postgres holds schemas, tables,
column lists, snapshots — all the metadata) and a **data path** (Parquet files on
S3/object storage). Catalog operations are plain DB transactions, so listing tables,
schema changes, and snapshot bookkeeping are fast and ACID — no slow object-store
manifest walking. A lakesh DuckLake profile therefore needs both `postgres_dsn` and
`data_path` (+ S3 creds for the data).

## Entry: Addressing — configurable catalog alias

```yaml
id: ducklake-addressing
importance: 0.85
tags: [ducklake, naming, attach, catalog]
connects-to: [two-halves]
```

lakesh runs `ATTACH 'ducklake:postgres:<dsn>' AS <catalog> (DATA_PATH '…')`. Query as
`<catalog>.<schema>.<table>` where `<catalog>` is the profile's `catalog` (default
`lake`). Confirm the alias with `lakesh_profiles`. `SHOW ALL TABLES` lists everything
attached; `DESCRIBE lake.<schema>.<table>` for one table's columns.

## Entry: Snapshots & time-travel

```yaml
id: ducklake-snapshots
importance: 0.8
tags: [ducklake, snapshot, time-travel, versioning]
connects-to: [ducklake-functions]
```

Every DuckLake change creates a snapshot, giving consistent point-in-time reads and
history. Reads see a consistent snapshot; time-travel selects an older one. Exact syntax
(`AT (VERSION => n)` / timestamp, or `ducklake_snapshots(...)`) tracks the extension
version — check current docs or `recall` rather than assuming. Inspecting history is
read-only and safe through `lakesh_query`.

## Entry: ducklake_* functions are mostly writes/admin

```yaml
id: ducklake-functions
importance: 0.7
tags: [ducklake, functions, writes, read-only]
connects-to: [ducklake-snapshots]
```

DuckLake exposes `CALL ducklake_*` procedures (e.g. snapshot management, cleanup,
expiration) and table functions. Most mutating ones are **writes** — `lakesh_query`'s
read-only gate rejects `CALL`/DML unless `[lakesh] allow_writes = true`. Stick to
`SELECT`/`SHOW`/`DESCRIBE` and read-only table functions for inspection; tell the user to
enable writes (or use the lakesh REPL) for maintenance operations.
