package query

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOnlyReadQueryNodesAreAccepted(t *testing.T) {
	for _, kind := range []string{"SELECT_NODE", "SET_OPERATION_NODE", "CTE_NODE", "RECURSIVE_CTE_NODE", "STATEMENT_NODE", "UPDATE_QUERY_NODE", "DELETE_QUERY_NODE", "INSERT_QUERY_NODE", "MERGE_QUERY_NODE", "COPY_QUERY_NODE", "unknown"} {
		t.Run(kind, func(t *testing.T) {
			node := map[string]any{"type": kind, "cte_map": map[string]any{}}
			parsed := map[string]any{"error": false, "statements": []any{map[string]any{"node": node}}}
			err := validateParsedAST(parsed)
			switch kind {
			case "SELECT_NODE", "SET_OPERATION_NODE", "CTE_NODE", "RECURSIVE_CTE_NODE":
				require.NoError(t, err)
			default:
				require.ErrorIs(t, err, ErrAccessDenied)
			}
		})
	}
}

func TestReadOnlyValidatorIsInstalled(t *testing.T) {
	src, err := os.ReadFile("validator.go")
	require.NoError(t, err)
	require.Contains(t, string(src), "FORK[read-only-query-nodes]")
	require.Contains(t, string(src), "validators = append(validators, &readOnlyNodeValidator{})")
}

func TestRemoteURIValidatorUsesParserDecoders(t *testing.T) {
	src, err := os.ReadFile("remote_uri.go")
	require.NoError(t, err)
	for _, fragment := range []string{"FORK[reader-path-arguments]", "v.checkReaderArguments(function, pathArguments, functionName)", "FORK[reader-string-literal]", "literal, ok := constantStringLiteral(node)"} {
		require.Contains(t, string(src), fragment)
	}
}
