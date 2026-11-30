package migrate

import (
	"errors"
	"strings"
)

// splitStatements splits a SQL script on top-level semicolons. It skips
// semicolons inside single-quoted strings (including E'...' strings with
// backslash escapes), double-quoted identifiers, dollar-quoted bodies,
// -- line comments and nested /* */ block comments. Statements holding only
// whitespace and comments are dropped.
func splitStatements(sql string) ([]string, error) {
	var stmts []string
	start := 0
	hasCode := false // the current statement contains more than whitespace/comments

	flush := func(end int) {
		if hasCode {
			stmts = append(stmts, strings.TrimSpace(sql[start:end]))
		}
		start = end + 1
		hasCode = false
	}

	for i := 0; i < len(sql); i++ {
		c := sql[i]
		switch {
		case c == '-' && i+1 < len(sql) && sql[i+1] == '-':
			for i < len(sql) && sql[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(sql) && sql[i+1] == '*':
			depth := 1
			i += 2
			for i < len(sql) && depth > 0 {
				switch {
				case sql[i] == '/' && i+1 < len(sql) && sql[i+1] == '*':
					depth++
					i += 2
				case sql[i] == '*' && i+1 < len(sql) && sql[i+1] == '/':
					depth--
					i += 2
				default:
					i++
				}
			}
			if depth > 0 {
				return nil, errors.New("unterminated block comment")
			}
			i-- // the loop's i++ moves past the comment
		case c == '\'':
			hasCode = true
			escapes := i > 0 && (sql[i-1] == 'E' || sql[i-1] == 'e') && (i < 2 || !isIdentByte(sql[i-2]))
			end, ok := endOfQuoted(sql, i, '\'', escapes)
			if !ok {
				return nil, errors.New("unterminated string literal")
			}
			i = end
		case c == '"':
			hasCode = true
			end, ok := endOfQuoted(sql, i, '"', false)
			if !ok {
				return nil, errors.New("unterminated quoted identifier")
			}
			i = end
		case c == '$' && (i == 0 || !isIdentByte(sql[i-1])):
			tag, ok := dollarTag(sql, i)
			if !ok {
				hasCode = true // a $1-style parameter or a stray $
				continue
			}
			hasCode = true
			closeAt := strings.Index(sql[i+len(tag):], tag)
			if closeAt < 0 {
				return nil, errors.New("unterminated dollar-quoted string " + tag)
			}
			i += len(tag) + closeAt + len(tag) - 1
		case c == ';':
			flush(i)
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
		default:
			hasCode = true
		}
	}
	flush(len(sql))
	return stmts, nil
}

// endOfQuoted returns the index of the quote closing the quoted run opening
// at sql[open]. A doubled quote is an escaped quote; with backslash set, a
// backslash escapes the next byte too.
func endOfQuoted(sql string, open int, quote byte, backslash bool) (int, bool) {
	for i := open + 1; i < len(sql); i++ {
		switch {
		case backslash && sql[i] == '\\':
			i++
		case sql[i] == quote:
			if i+1 < len(sql) && sql[i+1] == quote {
				i++
				continue
			}
			return i, true
		}
	}
	return 0, false
}

// dollarTag returns the opening tag ($$ or $name$) starting at sql[i].
func dollarTag(sql string, i int) (string, bool) {
	j := i + 1
	for j < len(sql) && (isIdentByte(sql[j]) && !(j == i+1 && sql[j] >= '0' && sql[j] <= '9')) {
		j++
	}
	if j < len(sql) && sql[j] == '$' {
		return sql[i : j+1], true
	}
	return "", false
}

func isIdentByte(b byte) bool {
	return b == '_' || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b >= 0x80
}
