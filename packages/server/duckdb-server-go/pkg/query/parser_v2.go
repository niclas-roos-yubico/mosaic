package query

import (
	"fmt"
	"slices"
	"strings"

	"github.com/niclas-roos-yubico/mosaic/packages/server/duckdb-server-go/pkg/functionset/remoteread"
)

func visitPathArguments(function map[string]any, paths remoteread.PathArguments, visit func(map[string]any)) error {
	rawArguments, modern := function["arguments"]
	if !modern {
		rawArguments = function["children"]
	}
	arguments, ok := rawArguments.([]any)
	if !ok {
		return fmt.Errorf("%w: missing arguments for path reader", ErrAccessDenied)
	}
	positional := 0
	for _, raw := range arguments {
		argument, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("%w: invalid reader argument", ErrAccessDenied)
		}
		expression := argument
		name := stringField(argument, "alias")
		if modern {
			expression, ok = argument["expression"].(map[string]any)
			name = stringField(argument, "name")
		}
		if !ok {
			return fmt.Errorf("%w: invalid path reader argument", ErrAccessDenied)
		}
		// DuckDB's table-function binder also treats an unqualified column = value as a named argument.
		if expression["type"] == "COMPARE_EQUAL" {
			left, _ := expression["left"].(map[string]any)
			columns, _ := left["column_names"].([]any)
			if left["type"] == "COLUMN_REF" && len(columns) == 1 {
				name, ok = columns[0].(string)
				expression, _ = expression["right"].(map[string]any)
				if !ok || expression == nil {
					return fmt.Errorf("%w: invalid named reader argument", ErrAccessDenied)
				}
			}
		}
		if name != "" {
			if slices.Contains(paths.Named, strings.ToLower(name)) {
				visit(expression)
			}
			continue
		}
		if slices.Contains(paths.Positional, positional) {
			visit(expression)
		}
		positional++
	}
	return nil
}

// DuckDB 2 serializes nested statements inside SELECT. Only read-only query node types are admitted.
type readOnlyNodeValidator struct {
	err error
}

func (v *readOnlyNodeValidator) CheckNode(node map[string]any, _ []string) {
	if _, isQuery := node["cte_map"]; !isQuery {
		return
	}
	switch node["type"] {
	case "SELECT_NODE", "SET_OPERATION_NODE", "CTE_NODE", "RECURSIVE_CTE_NODE":
	default:
		v.err = fmt.Errorf("%w: unsupported query node %v", ErrAccessDenied, node["type"])
	}
}

func (v *readOnlyNodeValidator) Validate() []error {
	if v.err != nil {
		return []error{v.err}
	}
	return nil
}

func (v *remoteURILiteralValidator) checkReaderArguments(function map[string]any, pathArguments remoteread.PathArguments, functionName string) {
	if err := visitPathArguments(function, pathArguments, func(argument map[string]any) {
		v.checkPathExpression(argument, functionName)
	}); err != nil {
		v.errs = append(v.errs, err)
	}
}
