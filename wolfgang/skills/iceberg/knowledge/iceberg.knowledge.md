# Knowledge: Apache Iceberg via DuckDB

---
domain: iceberg
relates-to: [lakesh, duckdb]
---

## Entry: REST catalog model — namespaces and tables

```yaml
id: rest-catalog-model
importance: 0.9
tags: [iceberg, catalog, namespace, rest]
connects-to: [iceberg-addressing]
```

An Iceberg REST catalog exposes **namespaces** (≈ schemas) each containing **tables**.
lakesh attaches it under `ice`. Discover with `SHOW ALL TABLES` or
`SELECT schema_name FROM information_schema.schemata`. The catalog only holds metadata
(pointers to snapshots/manifests); the actual rows live in Parquet on S3/object storage,
which is why a profile needs both the REST `uri` and `[…s3]` credentials.

## Entry: Addressing Iceberg tables

```yaml
id: iceberg-addressing
importance: 0.85
tags: [iceberg, naming, sql]
connects-to: [rest-catalog-model]
```

Use `ice.<namespace>.<table>`. Namespace is the Iceberg namespace (maps to a SQL
schema). Always `DESCRIBE ice.<ns>.<table>` to confirm columns before writing column
lists — Iceberg schema evolution means an older mental model of the columns may be stale.

## Entry: Snapshots and time-travel

```yaml
id: snapshots
importance: 0.8
tags: [iceberg, snapshot, time-travel, history]
connects-to: [schema-evolution]
```

Every commit to an Iceberg table creates a **snapshot**; the table retains history,
enabling time-travel reads (a prior snapshot id or timestamp) and rollback. Support and
exact syntax depend on the DuckDB `iceberg` extension version — check current docs /
`recall` before assuming `AT (VERSION => …)` vs metadata-table inspection. Metadata is
also queryable as Parquet/Avro manifests when extension-level time-travel isn't available.

## Entry: Schema evolution is first-class

```yaml
id: schema-evolution
importance: 0.8
tags: [iceberg, schema, evolution, correctness]
connects-to: [snapshots]
```

Iceberg supports add/drop/rename/reorder column and type promotion without rewriting
data, tracked by stable field-IDs. Consequence for querying: never hardcode column
positions or assume a column exists — `DESCRIBE` first, and prefer explicit column names
over `SELECT *` when a query must stay stable across schema changes.

## Entry: Predicate & projection pushdown

```yaml
id: pushdown
importance: 0.7
tags: [iceberg, performance, pushdown, parquet]
connects-to: []
```

DuckDB pushes `WHERE` filters and column projection down to Parquet + Iceberg manifests,
skipping files/row-groups via partition and column statistics. So filter early and select
only needed columns — `SELECT id, ts FROM ice.s.events WHERE ts >= DATE '2024-01-01'`
reads far less than `SELECT *`. Partitioned tables benefit most when the filter hits the
partition column.
