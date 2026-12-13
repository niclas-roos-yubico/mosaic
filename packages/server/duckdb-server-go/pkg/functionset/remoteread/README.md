# Remote-read function inventory

This package identifies reviewed DuckDB functions whose arguments can cause a
caller-controlled URI or path to be read. It is intentionally only an
inventory: the query package decides which expressions to inspect and which URI
prefixes to reject.

The query-layer prefix inventory is reviewed separately against the actual
`CanHandleFile` routing and scheme helpers in the pinned
[HTTPFS](https://github.com/duckdb/duckdb-httpfs/tree/f71cfdb4bff85b9e15b1f3b842d9aa395aff0167/src) and
[Azure](https://github.com/duckdb/duckdb-azure/tree/bf93a0af8f28fff67c0084c438d20124fd810948/src)
filesystem sources. DuckDB's generated extension-prefix map is only an
autoloading cross-check and omits `abfs://`, which the pinned Azure DFS
filesystem accepts.

The inventory contains 75 normalized function names reviewed against DuckDB
2.0.1 at
[`8d78114e`](https://github.com/duckdb/duckdb/tree/8d78114e90a53823803660bf821f6073ac87da8c).
Positional indexes are zero-based among unnamed SQL arguments. Named selectors
are lowercase DuckDB argument names. Each entry unions the path-bearing
selectors of all reviewed overloads.

| Source | Selectors | Functions |
| --- | --- | --- |
| [Autocomplete](https://github.com/duckdb/duckdb/blob/v2.0.1/extension/autocomplete/autocomplete_extension.cpp) | `0` | `sql_auto_complete` |
| [DuckDB core](https://github.com/duckdb/duckdb/tree/8d78114e90a53823803660bf821f6073ac87da8c/src/function/table) | `0`; `histogram` and `histogram_values` also `source` | `glob`, `histogram`, `histogram_values`, `query_table`, `read_blob`, `read_csv`, `read_csv_auto`, `read_duckdb`, `read_text`, `sniff_csv`, `read_single_csv_file` |
| [Parquet](https://github.com/duckdb/duckdb/tree/8d78114e90a53823803660bf821f6073ac87da8c/extension/parquet) | `0` | `parquet_bloom_probe`, `parquet_file_metadata`, `parquet_full_metadata`, `parquet_kv_metadata`, `parquet_metadata`, `parquet_scan`, `parquet_schema`, `read_parquet`, `parquet_page_index`, `read_single_parquet_file` |
| [JSON](https://github.com/duckdb/duckdb/tree/8d78114e90a53823803660bf821f6073ac87da8c/extension/json) | `0` | `read_json`, `read_json_auto`, `read_json_objects`, `read_json_objects_auto`, `read_ndjson`, `read_ndjson_auto`, `read_ndjson_objects`, `read_single_json_file` |
| [Delta](https://github.com/duckdb/duckdb-delta/tree/f41762b37b0e14f742a46f58ba59c2e656e08812) | `0`; `copy_dir` also `src_dir`; `delta_scan` also `log_tail` | `copy_dir`, `delta_domain_metadata`, `delta_list_files`, `delta_scan` |
| [Glue](https://github.com/duckdb/duckdb-aws-glue/tree/317342b6310341c9096c5e2e7601623ae3664b16) | `0`, `partitions` | `hive_scan` |
| [Iceberg](https://github.com/duckdb/duckdb-iceberg/tree/f979b5b28a044c49c38a26636ac01bc1f7047fa5) | `0` | `iceberg_column_stats`, `iceberg_metadata`, `iceberg_partition_stats`, `iceberg_scan`, `iceberg_snapshots`, `iceberg_files`, `iceberg_history`, `iceberg_manifests`, `iceberg_partition_specs`, `iceberg_partitions`, `iceberg_refs`, `iceberg_scan_plan`, `iceberg_scan_tasks`, `iceberg_schemas` |
| [Spatial](https://github.com/duckdb/duckdb-spatial/tree/37bff11aea111375eca0acad7b37a7ac41896af9) | `0`; `st_read` also `sibling_files` | `shapefile_meta`, `st_read`, `st_read_meta`, `st_readosm`, `st_readshp` |
| [Lance](https://github.com/lance-format/lance-duckdb/tree/86118537da79138e6ec5c7358f2384c7ae650ab0) | `0` | `__lance_cleanup_old_versions`, `__lance_compact_files`, `__lance_exec`, `__lance_namespace_scan`, `__lance_optimize_index`, `__lance_scan`, `__lance_set_auto_cleanup`, `__lance_show_auto_cleanup`, `lance_fts`, `lance_hybrid_search`, `lance_vector_search` |
| [DuckLake](https://github.com/duckdb/ducklake/tree/08089b16dc8a18ce04abb6efd87e25cb4d64803a) | `2` | `ducklake_add_data_files` |
| [SQLite](https://github.com/duckdb/duckdb-sqlite/tree/ce0987fda4f6393231c6783ee32f72ab873a6d3e) | `0` | `sqlite_attach`, `sqlite_scan` |
| [Avro](https://github.com/duckdb/duckdb-avro/tree/4176191c961fe5c0763976b8b869e30ba0e93054) | `0` | `read_avro`, `avro_metadata`, `read_single_avro_file` |
| [Excel](https://github.com/duckdb/duckdb-excel/tree/81bb84b115b97cc4edec4827714cac80da0127e1) | `0` | `read_xlsx` |
| [Postgres](https://github.com/duckdb/duckdb-postgres/tree/8b9d0bbe8de4c57fb90d9e2530f9ce39f8c4baf3) | `0` | `read_postgres_binary` |
| [Vortex](https://github.com/vortex-data/duckdb-vortex/tree/89091fc7dfa8b5e924b2596be65e2a91d6778ef5) | `0` | `read_vortex`, `vortex_scan` |

`copy_dir` is included because it reads its source before writing. DuckLake's
add-files function reads metadata from its third argument. Lance maintenance
functions open the dataset identified by their first argument, and
`__lance_namespace_scan` reads an HTTP endpoint. `sqlite_attach` is the legacy
table function, not the SQL `ATTACH` statement. The autoloadable
[`sql_auto_complete`](https://github.com/duckdb/duckdb/blob/v2.0.1/src/include/duckdb/main/extension_entries.hpp)
[registers one positional SQL-text argument and only suggestion-count named arguments](https://github.com/duckdb/duckdb/blob/v2.0.1/extension/autocomplete/autocomplete_extension.cpp),
then can pass an unterminated quoted path from that text to
[`FileSystem::ListFiles`](https://github.com/duckdb/duckdb/blob/v2.0.1/extension/autocomplete/autocomplete_extension.cpp).

The path-selector review deliberately excludes nested-SQL functions; the query
policy separately rejects the known stock and autoloadable binders and
executors `query`, `json_execute_serialized_sql`, and `json_serialize_plan`.
It also excludes attached-catalog functions whose arguments are catalog or table identifiers;
Postgres, MySQL, and ODBC connection-string functions; pure write destinations;
Lance functions whose arguments are only catalog identifiers; and proprietary
or unpinned extension behavior. `ducklake_scan` is excluded because its
catalog-visible argument is not used as a caller-provided path during normal
binding.

Replacement scans are a separate query AST surface. DuckDB 2.0.1 rewrites
recognized CSV/TSV, DuckDB database, Parquet, JSON, XLSX, Spatial, and Lance
paths to reader functions. A caller can also evade literal inspection through
constructed path expressions, macros, views, unreviewed nested-SQL executors,
operator-configured S3 scheme aliases, extension-defined schemes, metadata that references remote files, or filesystem
conventions such as GDAL `/vsi*` paths. This inventory supports best-effort
hardening against common accidental or opportunistic remote scans, not a
sandbox.
