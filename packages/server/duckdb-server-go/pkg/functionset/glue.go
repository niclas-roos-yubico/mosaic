package functionset

// Source: https://github.com/duckdb/duckdb-aws-glue/tree/317342b6310341c9096c5e2e7601623ae3664b16
var glueComputeFunctions = [...]string{}

var glueElevatedFunctions = [...]string{
	"glue_add_partition",
	"glue_alter_table",
	"glue_drop_partition",
	"glue_get_database_response",
	"glue_get_partition_response",
	"glue_get_table_response",
	"glue_partitions",
	"glue_rename_partition",
	"glue_repair_table",
	"glue_replace_columns",
	"glue_requests",
	"glue_set_partition_location",
	"glue_set_table_location",
	"hive_scan",
}
