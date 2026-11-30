package agentquery

import (
	"strings"
	"unicode/utf8"
)

// NormalizeQualifiedField converts an ergonomic dotted field path (e.g. "taskboard.state")
// to a canonical composable-query.v1 field identifier ("taskboard__state").
func NormalizeQualifiedField(name string) string {
	return strings.ReplaceAll(name, ".", "__")
}

// NormalizeQualifiedExpression rewrites dotted field paths outside double-quoted string literals
// into canonical "__" identifiers while preserving string contents and numeric literals.
func NormalizeQualifiedExpression(expr string) string {
	var b strings.Builder
	b.Grow(len(expr) + 16)
	inStr, escaped := false, false
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		if inStr {
			b.WriteByte(c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			b.WriteByte(c)
			continue
		}
		if c == '.' && i > 0 && i+1 < len(expr) && isPathIdentChar(expr[i-1]) && isPathIdentStart(expr[i+1]) {
			b.WriteString("__")
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func isPathIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isPathIdentChar(c byte) bool {
	return isPathIdentStart(c) || (c >= '0' && c <= '9')
}

// ParsePredicate parses a standalone composable-query.v1 predicate expression under QueryLimits
// without requiring a synthetic "op() where " statement prefix.
func ParsePredicate(expr string, limits QueryLimits) (*Expression, error) {
	l, err := normalizeQueryLimits(limits)
	if err != nil {
		return nil, err
	}
	if !utf8.ValidString(expr) {
		return nil, qmError("predicate_syntax", "invalid query syntax")
	}
	if uint64(len(expr)) > l.MaxSourceBytes {
		return nil, qmError("predicate_limit", "query limit exceeded")
	}
	p := &qmParser{input: expr, limits: l, statement: 1}
	p.ws()
	if p.end() {
		return nil, qmError("predicate_syntax", "invalid query syntax")
	}
	ast, err := p.expression(1)
	if err != nil {
		return nil, err
	}
	if !p.end() {
		return nil, qmError("predicate_syntax", "invalid query syntax")
	}
	return ast, nil
}

// ParseQualifiedPredicate normalizes dotted field paths (e.g. "taskboard.state") into
// canonical "__" identifiers and parses the predicate under QueryLimits.
func ParseQualifiedPredicate(expr string, limits QueryLimits) (*Expression, error) {
	return ParsePredicate(NormalizeQualifiedExpression(expr), limits)
}

// DSLCall is a transport-agnostic parsed representation of a single agentquery call statement
// suitable for remote HTTP/gRPC CLI clients.
type DSLCall struct {
	Operation      string
	PositionalArgs []string
	NamedArgs      map[string]string
	Where          *Expression
	WhereCanonical string
	Sort           []SortCriterion
	GroupBy        *GroupCriterion
	Skip           *uint64
	Take           *uint64
	Fields         []string
}

// ParseDSLCall parses a single agentquery call (supporting dotted paths inside where/sortOrder/groupBy)
// into a transport-agnostic DSLCall struct.
func ParseDSLCall(input string, limits QueryLimits) (DSLCall, error) {
	norm := normalizeClauseQualifiedPaths(input)
	m, err := ParseQueryModel(norm, limits)
	if err != nil {
		return DSLCall{}, err
	}
	if len(m.Statements) != 1 {
		return DSLCall{}, qmError("predicate_syntax", "expected single call statement")
	}
	st := m.Statements[0]
	call := DSLCall{
		Operation: st.Call.Operation,
		NamedArgs: make(map[string]string),
		Where:     st.Where,
		Sort:      st.SortOrder,
		GroupBy:   st.GroupBy,
		Skip:      st.Skip,
		Take:      st.Take,
		Fields:    st.Call.Fields,
	}
	for _, a := range st.Call.Args {
		if a.Key == "" {
			call.PositionalArgs = append(call.PositionalArgs, a.Value)
		} else {
			call.NamedArgs[a.Key] = a.Value
		}
	}
	if st.Where != nil {
		var b strings.Builder
		if err := renderExpression(&b, st.Where, map[*Expression]bool{}); err == nil {
			call.WhereCanonical = b.String()
		}
	}
	return call, nil
}

// normalizeClauseQualifiedPaths rewrites dotted field paths ONLY after the call's closing ')',
// leaving dotted operation names (e.g. "views.project") and arg values intact.
func normalizeClauseQualifiedPaths(input string) string {
	inStr, escaped := false, false
	depth := 0
	for i := 0; i < len(input); i++ {
		c := input[i]
		if inStr {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
		} else if c == '(' {
			depth++
		} else if c == ')' {
			depth--
			if depth == 0 {
				return input[:i+1] + NormalizeQualifiedExpression(input[i+1:])
			}
		}
	}
	return input
}
