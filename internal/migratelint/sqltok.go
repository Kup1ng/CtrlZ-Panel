package migratelint

import (
	"fmt"
	"strings"
)

// A reader of just enough PostgreSQL to split a migration into statements and to see its leading words.
//
// The expand/contract lint (lint.go) must tell `ALTER TABLE t ADD COLUMN ...` from `ALTER TABLE t DROP COLUMN ...`, and
// must not be fooled by a `;` or a keyword inside a string, a comment or a function body. A regular expression over the
// text is fooled by all three (the migrations carry plpgsql bodies of hundreds of lines in $$ quotes), so the text is
// tokenised first and the lint reads tokens. It does not parse SQL: it only has to be exact about where a statement ends
// and which of its words stand at the top level.

type tokKind uint8

const (
	tkWord   tokKind = iota // a keyword or an unquoted name
	tkIdent                 // "a quoted name" (text is the name without its quotes)
	tkNumber                // 12, 1.5, 1e3
	tkString                // 'text', E'text' or a dollar-quoted body (text is what lies inside)
	tkPunct                 // one character: ( ) , ; . : = + - * / [ ] and so on
)

type token struct {
	kind tokKind
	text string
	line int // 1-based line of the token's first character
	// depth is the parenthesis nesting of the token. A "(" and its ")" both carry the depth outside them, so a
	// statement's own words are the ones with depth 0.
	depth int
}

func (t token) isWord(kw string) bool { return t.kind == tkWord && strings.EqualFold(t.text, kw) }
func (t token) isPunct(c string) bool { return t.kind == tkPunct && t.text == c }
func (t token) isName() bool          { return t.kind == tkWord || t.kind == tkIdent }
func (t token) lower() string         { return strings.ToLower(t.text) }
func isIdentStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}
func isIdentPart(c byte) bool { return isIdentStart(c) || c >= '0' && c <= '9' || c == '$' }
func isDigit(c byte) bool     { return c >= '0' && c <= '9' }
func (t token) isAnyWord(kws ...string) bool {
	for _, k := range kws {
		if t.isWord(k) {
			return true
		}
	}
	return false
}

// statement is the tokens of one SQL statement, without its closing ";".
type statement struct {
	toks []token
	line int // line of its first token
}

// tokenize reads text into tokens. Comments are dropped; the lint finds the "-- ctrlz:" lines in the raw text, because they
// are about where a line sits, not about what it says. An unterminated string, quoted name, comment or dollar quote is an
// error, since everything after it would be read as part of it.
func tokenize(text string) ([]token, error) {
	var out []token
	line, depth := 1, 0
	i, n := 0, len(text)
	for i < n {
		c := text[i]
		switch {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v':
			i++
		case c == '-' && i+1 < n && text[i+1] == '-':
			for i < n && text[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < n && text[i+1] == '*':
			// Block comments nest in PostgreSQL.
			start, nest := line, 1
			i += 2
			for nest > 0 {
				if i >= n {
					return nil, fmt.Errorf("line %d: a /* comment is never closed", start)
				}
				switch {
				case text[i] == '/' && i+1 < n && text[i+1] == '*':
					nest++
					i += 2
				case text[i] == '*' && i+1 < n && text[i+1] == '/':
					nest--
					i += 2
				default:
					if text[i] == '\n' {
						line++
					}
					i++
				}
			}
		case c == '\'':
			s, next, nl, err := scanQuoted(text, i, '\'', false, line)
			if err != nil {
				return nil, err
			}
			out = append(out, token{kind: tkString, text: s, line: line, depth: depth})
			line += nl
			i = next
		case c == '"':
			s, next, nl, err := scanQuoted(text, i, '"', false, line)
			if err != nil {
				return nil, err
			}
			out = append(out, token{kind: tkIdent, text: s, line: line, depth: depth})
			line += nl
			i = next
		case c == '$':
			if tag, ok := dollarTag(text, i); ok {
				end := strings.Index(text[i+len(tag):], tag)
				if end < 0 {
					return nil, fmt.Errorf("line %d: a %s quote is never closed", line, tag)
				}
				body := text[i+len(tag) : i+len(tag)+end]
				out = append(out, token{kind: tkString, text: body, line: line, depth: depth})
				line += strings.Count(body, "\n")
				i += len(tag) + end + len(tag)
				continue
			}
			// $1 and the like: a parameter, one word.
			j := i + 1
			for j < n && isDigit(text[j]) {
				j++
			}
			out = append(out, token{kind: tkWord, text: text[i:j], line: line, depth: depth})
			i = j
		case isIdentStart(c):
			j := i + 1
			for j < n && isIdentPart(text[j]) {
				j++
			}
			word := text[i:j]
			// E'..' reads a backslash as an escape, so its end is not where the next quote is.
			if (word == "E" || word == "e") && j < n && text[j] == '\'' {
				s, next, nl, err := scanQuoted(text, j, '\'', true, line)
				if err != nil {
					return nil, err
				}
				out = append(out, token{kind: tkString, text: s, line: line, depth: depth})
				line += nl
				i = next
				continue
			}
			out = append(out, token{kind: tkWord, text: word, line: line, depth: depth})
			i = j
		case isDigit(c):
			j := i + 1
			for j < n && (isDigit(text[j]) || text[j] == '.' || text[j] == '_') {
				j++
			}
			// An exponent: 1e3, 1.5E-2.
			if j < n && (text[j] == 'e' || text[j] == 'E') {
				k := j + 1
				if k < n && (text[k] == '+' || text[k] == '-') {
					k++
				}
				if k < n && isDigit(text[k]) {
					for k < n && isDigit(text[k]) {
						k++
					}
					j = k
				}
			}
			out = append(out, token{kind: tkNumber, text: text[i:j], line: line, depth: depth})
			i = j
		default:
			t := token{kind: tkPunct, text: string(c), line: line, depth: depth}
			switch c {
			case '(', '[':
				depth++
			case ')', ']':
				if depth > 0 {
					depth--
				}
				t.depth = depth
			}
			out = append(out, t)
			i++
		}
	}
	return out, nil
}

// scanQuoted reads a quoted run that starts at text[i] (the quote). A doubled quote is one quote of the content; with
// backslash set a backslash takes the next character with it. It returns the content, the index after the closing quote
// and the number of newlines it crossed.
func scanQuoted(text string, i int, quote byte, backslash bool, line int) (content string, next, newlines int, err error) {
	var b strings.Builder
	j := i + 1
	for j < len(text) {
		c := text[j]
		switch {
		case backslash && c == '\\' && j+1 < len(text):
			b.WriteByte(c)
			b.WriteByte(text[j+1])
			if text[j+1] == '\n' {
				newlines++
			}
			j += 2
			continue
		case c == quote:
			if j+1 < len(text) && text[j+1] == quote {
				b.WriteByte(quote)
				j += 2
				continue
			}
			return b.String(), j + 1, newlines, nil
		case c == '\n':
			newlines++
		}
		b.WriteByte(c)
		j++
	}
	return "", 0, 0, fmt.Errorf("line %d: a %c quote is never closed", line, quote)
}

// dollarTag reports the opening tag ($$ or $name$) at text[i]. "$1" is not one, and neither is a "$" inside a word, which
// the caller never asks about because it reads words whole.
func dollarTag(text string, i int) (string, bool) {
	j := i + 1
	if j < len(text) && text[j] == '$' {
		return "$$", true
	}
	if j >= len(text) || !isIdentStart(text[j]) {
		return "", false
	}
	for j < len(text) && isIdentPart(text[j]) && text[j] != '$' {
		j++
	}
	if j < len(text) && text[j] == '$' {
		return text[i : j+1], true
	}
	return "", false
}

// statements splits tokens at the ";" tokens of depth 0.
func statements(toks []token) []statement {
	var out []statement
	var cur []token
	flush := func() {
		if len(cur) > 0 {
			out = append(out, statement{toks: cur, line: cur[0].line})
			cur = nil
		}
	}
	for _, t := range toks {
		if t.isPunct(";") && t.depth == 0 {
			flush()
			continue
		}
		cur = append(cur, t)
	}
	flush()
	return out
}

// qname reads a possibly schema-qualified name that starts at toks[i] and returns it lower-cased, with the schemas the
// migrations qualify with ("ctrlz.") left off, and the index after it. ok is false when toks[i] does not start a name.
func qname(toks []token, i int) (name string, next int, ok bool) {
	if i >= len(toks) || !toks[i].isName() {
		return "", i, false
	}
	parts := []string{strings.ToLower(toks[i].text)}
	i++
	for i+1 < len(toks) && toks[i].isPunct(".") && toks[i+1].isName() {
		parts = append(parts, strings.ToLower(toks[i+1].text))
		i += 2
	}
	return objectKey(strings.Join(parts, ".")), i, true
}

// objectKey is the name an object is known by in the lint: the schema "ctrlz" and "public" are left off, because a
// migration may write a table either way and means the same one.
func objectKey(name string) string {
	for _, p := range []string{"ctrlz.", "public."} {
		name = strings.TrimPrefix(name, p)
	}
	return name
}
