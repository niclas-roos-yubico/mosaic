package functionset

// DuckDB pins https://github.com/vortex-data/duckdb-vortex/tree/89091fc7dfa8b5e924b2596be65e2a91d6778ef5,
// whose lockfile pins https://github.com/vortex-data/vortex/tree/345b6d9c0aaa17c55cc38d831f6e76dc566cd1af/vortex-duckdb.
var vortexComputeFunctions = [...]string{}

var vortexElevatedFunctions = [...]string{
	"read_vortex",
	"vortex_scan",
	"vortex_version",
}
