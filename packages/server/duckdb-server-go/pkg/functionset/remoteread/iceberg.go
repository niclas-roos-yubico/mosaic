package remoteread

var icebergFunctions = map[string]PathArguments{
	"iceberg_column_stats":    positionalPath(0),
	"iceberg_files":           positionalPath(0),
	"iceberg_history":         positionalPath(0),
	"iceberg_manifests":       positionalPath(0),
	"iceberg_metadata":        positionalPath(0),
	"iceberg_partition_specs": positionalPath(0),
	"iceberg_partition_stats": positionalPath(0),
	"iceberg_partitions":      positionalPath(0),
	"iceberg_refs":            positionalPath(0),
	"iceberg_scan":            positionalPath(0),
	"iceberg_scan_plan":       positionalPath(0),
	"iceberg_scan_tasks":      positionalPath(0),
	"iceberg_schemas":         positionalPath(0),
	"iceberg_snapshots":       positionalPath(0),
}
