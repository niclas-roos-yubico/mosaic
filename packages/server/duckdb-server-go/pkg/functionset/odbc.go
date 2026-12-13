package functionset

// Source: https://github.com/duckdb/odbc-scanner/tree/ef4382fbfcb238e3012373384ae4e1953f3736a3
var odbcComputeFunctions = [...]string{}

var odbcElevatedFunctions = [...]string{
	"odbc_begin_transaction",
	"odbc_bind_params",
	"odbc_cancel_query",
	"odbc_close",
	"odbc_commit",
	"odbc_connect",
	"odbc_copy",
	"odbc_create_params",
	"odbc_list_data_sources",
	"odbc_list_drivers",
	"odbc_query",
	"odbc_rollback",
}
