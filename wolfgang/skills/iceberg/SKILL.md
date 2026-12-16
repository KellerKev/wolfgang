---
name: iceberg
description: >-
  Work with Apache Iceberg tables through an Iceberg REST catalog (Polaris, Nessie,
  Lakekeeper, managed REST, duckicelake) via lakesh/DuckDB. Use for namespaces,
  table metadata, snapshots/time-travel, and schema evolution. Triggers: iceberg,
  REST catalog, snapshot, time travel, namespace, manifest, table format.
allowed-tools:
  - lakesh_query
  - lakesh_profiles
  - recall
---

# Apache Iceberg (via lakesh / DuckDB)

Iceberg is an open table format: a catalog tracks **namespaces** and **tables**, and
each table is a set of Parquet data files plus snapshot/manifest metadata. lakesh
attaches an Iceberg **REST catalog** under the alias `ice`, and DuckDB's `iceberg`
extension does the reading. You query it with ordinary SQL via `lakesh_query`.

## Orientation

- `lakesh_profiles` → which profiles are Iceberg REST (`type = "iceberg-rest"`).
- `SHOW ALL TABLES` → namespaces + tables visible under `ice`.
- `SELECT schema_name FROM information_schema.schemata` → namespaces.
- `DESCRIBE ice.<namespace>.<table>` → columns, types, nullability.

## What to know

- **Addressing**: `ice.<namespace>.<table>` (namespace == schema). Nested namespaces
  may appear dotted depending on the catalog.
- **Snapshots / time-travel**: Iceberg tables keep a history. Where the DuckDB iceberg
  extension supports it, you can read a prior version — otherwise inspect metadata
  tables. Use `recall(scope="skill:iceberg", query="time travel")` for the current
  syntax before assuming it.
- **Schema evolution**: columns can be added/renamed/dropped over a table's life; always
  `DESCRIBE` before writing column lists rather than trusting older knowledge.
- **Read-only**: querying a catalog is read-only here; creating/altering Iceberg tables
  is out of scope for `lakesh_query` (writes are gated).

## Example config (Iceberg REST profile)

```toml
# ~/.config/lakesh/config.toml
default = "local"

[profiles.local]
uri       = "http://127.0.0.1:8181"   # REST catalog endpoint
warehouse = "lake"

[profiles.local.s3]                    # data files (MinIO/S3)
endpoint   = "http://127.0.0.1:9000"
access_key = "minioadmin"
secret_key = "minioadmin"
path_style = true
```

Tested against [duckicelake](https://github.com/KellerKev/duckicelake); works against
any Iceberg REST catalog (Polaris, Nessie, Lakekeeper, managed REST).
