package functionset

// Source: https://github.com/duckdb/duckdb-postgres/tree/8b9d0bbe8de4c57fb90d9e2530f9ce39f8c4baf3
var postgresComputeFunctions = [...]string{
	"postgres_hstore_get",
	"postgres_hstore_to_json",
}

var postgresElevatedFunctions = [...]string{
	"postgres_clear_cache",
	"postgres_close_pinned_connection",
	"postgres_configure_pool",
	"postgres_execute",
	"postgres_pin_connection",
	"postgres_query",
	"read_postgres_binary",
}
