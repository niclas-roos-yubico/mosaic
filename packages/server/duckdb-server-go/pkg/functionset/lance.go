package functionset

// Source: https://github.com/lance-format/lance-duckdb/tree/86118537da79138e6ec5c7358f2384c7ae650ab0
var lanceComputeFunctions = [...]string{}

var lanceElevatedFunctions = [...]string{
	"__lance_cleanup_old_versions",
	"__lance_compact_files",
	"__lance_exec",
	"__lance_namespace_scan",
	"__lance_optimize_index",
	"__lance_scan",
	"__lance_set_auto_cleanup",
	"__lance_show_auto_cleanup",
	"__lance_truncate_table",
	"lance_fts",
	"lance_hybrid_search",
	"lance_vector_search",
}
