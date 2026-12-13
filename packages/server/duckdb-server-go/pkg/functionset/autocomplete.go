package functionset

// These inventories match DuckDB 2.0.1 at 8d78114e90a53823803660bf821f6073ac87da8c.
var autocompleteComputeFunctions = [...]string{
	"check_peg_parser",
	"duckdb_format_sql",
	"sql_tokenize",
}

var autocompleteElevatedFunctions = [...]string{
	"disable_peg_parser",
	"enable_peg_parser",
	"sql_auto_complete",
}
