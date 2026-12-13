package functionset

// Source: https://github.com/duckdb/duckdb-quack/tree/3bc63c01f80a13d57ca02a721dd13908c1d934c1
var quackComputeFunctions = [...]string{
	"quack_check_token",
	"quack_nop_authorization",
	"quack_uri_parser",
}

var quackElevatedFunctions = [...]string{
	"quack_active_connections",
	"quack_cancel",
	"quack_clear_cache",
	"quack_connection_id",
	"quack_generate_keys",
	"quack_identify",
	"quack_query",
	"quack_query_by_name",
	"quack_serve",
	"quack_server_list",
	"quack_stop",
	"scan_data_from_quack_client",
	"whoami",
}
