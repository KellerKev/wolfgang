---
name: ducklake
description: >-
  Query DuckLake lakehouses through lakesh — a metastore that keeps table metadata in
  a SQL database (Postgres) and data as Parquet on object storage. Use for DuckLake
  profiles, ATTACH semantics, snapshots, and ducklake_* functions. Triggers: ducklake,
  metastore, postgres metadata, lakehouse catalog, data_path.
allowed-tools:
  - lakesh_query
  - lakesh_profiles
  - recall
---

# DuckLake (via lakesh)

[DuckLake](https://ducklake.select) is a lakehouse format where **table metadata lives
in a SQL database** (typically Postgres) and **data lives as Parquet** on object storage.
That makes catalog operations transactional and cheap (a DB query) instead of listing
object-store files. lakesh attaches a DuckLake metastore under the profile's `catalog`
alias (default `lake`); DuckDB's `ducklake` extension does the work.

## Orientation

- `lakesh_profiles` → which profiles are DuckLake (`type = "ducklake"`) and their catalog
  alias.
- `SHOW ALL TABLES` → tables under the DuckLake catalog (e.g. `lake.<schema>.<table>`).
- `DESCRIBE lake.<schema>.<table>` → columns + types.

## What to know

- **Addressing**: `lake.<schema>.<table>` (or whatever `catalog` the profile set). Unlike
  Iceberg's `ice`, the alias is configurable per profile.
- **Two halves**: a `postgres_dsn` (metadata) + a `data_path` (e.g. `s3://bucket/prefix/`)
  for Parquet. A profile needs both, plus S3 credentials for the data path.
- **Snapshots**: DuckLake is versioned — every change is a snapshot, enabling time-travel
  and consistent reads. The `ducklake_*` table functions expose snapshots and metadata;
  `recall(scope="skill:ducklake", query="snapshots")` for current syntax before assuming.
- **Read-only here**: `lakesh_query` won't run `CALL ducklake_*` writes or DML unless the
  user enabled `[lakesh] allow_writes`. Inspecting via `SELECT`/`SHOW`/`DESCRIBE` is fine.

## Example config (DuckLake profile)

```toml
# ~/.config/lakesh/config.toml
[profiles.lake_direct]
type         = "ducklake"
postgres_dsn = "dbname=ducklake host=/tmp/.pgsock port=55432 user=ducklake"
data_path    = "s3://lakehouse/data/"
catalog      = "lake"               # ATTACH alias → query as lake.<schema>.<table>

[profiles.lake_direct.s3]
endpoint   = "http://127.0.0.1:9000"
access_key = "minioadmin"
secret_key = "minioadmin"
path_style = true
```

lakesh issues `ATTACH 'ducklake:postgres:<dsn>' AS <catalog> (DATA_PATH '…')` for you —
you just write SQL against `<catalog>.<schema>.<table>`.
