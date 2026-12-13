package remoteread

var glueFunctions = map[string]PathArguments{
	"hive_scan": positionalPath(0, "partitions"),
}
