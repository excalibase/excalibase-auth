package migrate

import "strings"

// splitStatements cuts a MySQL script at the semicolons that end a statement,
// not at those inside a comment, a string or a quoted name. A part that holds
// only comments is left out: MySQL refuses it as an empty query.
func splitStatements(script string) []string {
	var statements []string
	start, hasCode := 0, false
	keep := func(end int) {
		if hasCode {
			statements = append(statements, strings.TrimSpace(script[start:end]))
		}
		start, hasCode = end+1, false
	}
	for i := 0; i < len(script); {
		if end, ok := commentEnd(script, i); ok {
			i = end
			continue
		}
		switch c := script[i]; c {
		case '\'', '"', '`':
			i, hasCode = quoteEnd(script, i), true
			continue
		case ';':
			keep(i)
		default:
			hasCode = hasCode || c > ' '
		}
		i++
	}
	keep(len(script))
	return statements
}

// commentEnd is where the comment starting at i ends, if one starts there.
// /*! is code: MySQL runs what is inside.
func commentEnd(script string, i int) (int, bool) {
	rest := script[i:]
	switch {
	case rest[0] == '#', strings.HasPrefix(rest, "--") && (len(rest) == 2 || rest[2] <= ' '):
		return i + endOf(rest, "\n"), true
	case strings.HasPrefix(rest, "/*") && !strings.HasPrefix(rest, "/*!"):
		return i + 2 + endOf(rest[2:], "*/"), true
	}
	return 0, false
}

// endOf is the length of text up to and with mark, or all of it.
func endOf(text, mark string) int {
	if at := strings.Index(text, mark); at >= 0 {
		return at + len(mark)
	}
	return len(text)
}

// quoteEnd is the position after the quote opened at i. A doubled quote stays
// inside, and so does an escaped one in a string (not in a `name`).
func quoteEnd(script string, i int) int {
	quote := script[i]
	for j := i + 1; j < len(script); j++ {
		switch {
		case script[j] == '\\' && quote != '`':
			j++
		case script[j] != quote:
		case j+1 < len(script) && script[j+1] == quote:
			j++
		default:
			return j + 1
		}
	}
	return len(script)
}
