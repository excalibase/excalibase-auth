package migrate

import (
	"slices"
	"testing"
)

func TestSplitMySQLStatements(t *testing.T) {
	cases := map[string]struct {
		script string
		want   []string
	}{
		"two":                 {"SELECT 1;\nSELECT 2;", []string{"SELECT 1", "SELECT 2"}},
		"no final semicolon":  {"SELECT 1; SELECT 2", []string{"SELECT 1", "SELECT 2"}},
		"dash comment":        {"SELECT 1 -- a; b\n, 2;", []string{"SELECT 1 -- a; b\n, 2"}},
		"dash comment at end": {"SELECT 1; --\n-- done; really\n", []string{"SELECT 1"}},
		"two dashes, no gap":  {"SELECT 1--1; SELECT 2", []string{"SELECT 1--1", "SELECT 2"}},
		"hash comment":        {"# a; b\nSELECT 1;", []string{"# a; b\nSELECT 1"}},
		"block comment":       {"/* a; b */ SELECT 1; /* tail; */", []string{"/* a; b */ SELECT 1"}},
		"versioned comment":   {"/*!80000 SELECT 1 */;", []string{"/*!80000 SELECT 1 */"}},
		"single quotes":       {"SELECT 'a;''b\\';c'; SELECT 2", []string{"SELECT 'a;''b\\';c'", "SELECT 2"}},
		"double quotes":       {`SELECT "a;""b"; SELECT 2`, []string{`SELECT "a;""b"`, "SELECT 2"}},
		"backticks":           {"SELECT `a;\\`; SELECT 2", []string{"SELECT `a;\\`", "SELECT 2"}},
		"comment in a string": {"SELECT '--', '/*'; SELECT 2", []string{"SELECT '--', '/*'", "SELECT 2"}},
		"empty statements":    {";;\n ;", nil},
		"unclosed comment":    {"SELECT 1; /* a;", []string{"SELECT 1"}},
		"unclosed quote":      {"SELECT 'a;", []string{"SELECT 'a;"}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if got := splitStatements(c.script); !slices.Equal(got, c.want) {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
}
