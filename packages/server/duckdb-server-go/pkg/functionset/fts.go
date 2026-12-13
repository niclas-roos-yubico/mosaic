package functionset

// Source: https://github.com/duckdb/duckdb-fts/tree/623ee80e0bd5a771347f7dd320915cc3ef2fb965
var ftsComputeFunctions = [...]string{
	"fts_analyze_pattern",
	"fts_near_tf",
	"fts_tokenize_opensearch_standard",
	"stem",
}

var ftsElevatedFunctions = [...]string{
	"create_fts_boolean_query_macros",
	"create_fts_index",
	"drop_fts_index",
}
