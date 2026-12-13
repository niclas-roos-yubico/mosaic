package functionset

// Source: https://github.com/duckdb/duckdb-iceberg/tree/f979b5b28a044c49c38a26636ac01bc1f7047fa5
var icebergComputeFunctions = [...]string{
	"iceberg_bucket",
	"iceberg_truncate",
}

var icebergElevatedFunctions = [...]string{
	"iceberg_column_stats",
	"iceberg_expire_snapshots",
	"iceberg_files",
	"iceberg_history",
	"iceberg_load_table_response",
	"iceberg_manifests",
	"iceberg_metadata",
	"iceberg_partition_specs",
	"iceberg_partition_stats",
	"iceberg_partitions",
	"iceberg_refs",
	"iceberg_rewrite_data_files",
	"iceberg_rollback_to_snapshot",
	"iceberg_scan",
	"iceberg_scan_plan",
	"iceberg_scan_tasks",
	"iceberg_schema_properties",
	"iceberg_schemas",
	"iceberg_snapshots",
	"iceberg_table_properties",
	"iceberg_to_ducklake",
	"iceberg_view_metadata",
	"remove_iceberg_schema_properties",
	"remove_iceberg_table_properties",
	"set_iceberg_schema_properties",
	"set_iceberg_table_properties",
}
