package functionset

// Source: https://github.com/duckdb/duckdb/tree/8d78114e90a53823803660bf821f6073ac87da8c/extension/parquet
var parquetComputeFunctions = [...]string{
	"variant_bytes_to_variant",
	"variant_to_parquet_variant",
}

var parquetElevatedFunctions = [...]string{
	"add_parquet_key",
	"parquet_bloom_probe",
	"parquet_file_metadata",
	"parquet_full_metadata",
	"parquet_kv_metadata",
	"parquet_metadata",
	"parquet_page_index",
	"parquet_scan",
	"parquet_schema",
	"read_parquet",
	"read_single_parquet_file",
}
