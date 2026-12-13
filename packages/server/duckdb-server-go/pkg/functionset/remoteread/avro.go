package remoteread

var avroFunctions = map[string]PathArguments{
	"avro_metadata":         positionalPath(0),
	"read_avro":             positionalPath(0),
	"read_single_avro_file": positionalPath(0),
}
