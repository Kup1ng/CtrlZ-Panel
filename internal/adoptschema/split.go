package adoptschema

import "strings"

// statements cuts a dump into its statements, so that the order of a dump does not matter and the lines of a function body stay
// together: sorted lines would take two functions that swapped bodies for the same schema. Comments outside quotes are dropped, and so
// are the psql lines `\restrict` and `\unrestrict`, whose token is new in every dump.
func statements(text string) []string {
	var out []string
	var b strings.Builder
	flush := func() {
		if s := strings.TrimSpace(b.String()); s != "" {
			out = append(out, s)
		}
		b.Reset()
	}
	for i := 0; i < len(text); {
		c := text[i]
		switch {
		case c == '-' && i+1 < len(text) && text[i+1] == '-':
			if n := strings.IndexByte(text[i:], '\n'); n >= 0 {
				i += n
			} else {
				i = len(text)
			}
			continue
		case c == '\\' && strings.TrimSpace(b.String()) == "":
			// A psql line at the start of a statement, such as \connect, is a statement of its own: it ends with the line.
			end := len(text)
			if n := strings.IndexByte(text[i:], '\n'); n >= 0 {
				end = i + n
			}
			line := strings.TrimSpace(text[i:end])
			if !strings.HasPrefix(line, `\restrict`) && !strings.HasPrefix(line, `\unrestrict`) {
				out = append(out, line)
			}
			b.Reset()
			i = end
			continue
		}
		if end := quoted(text, i); end > i {
			b.WriteString(text[i:end])
			i = end
			continue
		}
		b.WriteByte(c)
		i++
		if c == ';' {
			flush()
		}
	}
	flush()
	return out
}

// quoted is the end of the quoted string, identifier or dollar-quoted body that starts at i, and i when none does. One that is not
// closed runs to the end of the text, so that nothing inside it is read as SQL.
func quoted(text string, i int) int {
	switch q := text[i]; q {
	case '\'', '"':
		// A backslash escapes only in an E'...' string: pg_dump writes standard_conforming_strings.
		escapes := q == '\'' && i > 0 && (text[i-1] == 'E' || text[i-1] == 'e') && (i < 2 || !identByte(text[i-2]))
		for j := i + 1; j < len(text); j++ {
			switch {
			case escapes && text[j] == '\\':
				j++
			case text[j] != q:
			case j+1 < len(text) && text[j+1] == q:
				j++
			default:
				return j + 1
			}
		}
		return len(text)
	case '$':
		// $tag$ ... $tag$; a `$` inside an identifier or before a digit opens nothing.
		if i > 0 && identByte(text[i-1]) {
			return i
		}
		j := i + 1
		for j < len(text) && identByte(text[j]) && (j > i+1 || text[j] < '0' || text[j] > '9') {
			j++
		}
		if j >= len(text) || text[j] != '$' {
			return i
		}
		tag := text[i : j+1]
		if n := strings.Index(text[j+1:], tag); n >= 0 {
			return j + 1 + n + len(tag)
		}
		return len(text)
	}
	return i
}

func identByte(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// topIndex is the first place of sep in s outside quotes and parentheses, -1 when there is none.
func topIndex(s, sep string) int {
	depth := 0
	for i := 0; i < len(s); {
		if end := quoted(s, i); end > i {
			i = end
			continue
		}
		switch {
		case depth == 0 && strings.HasPrefix(s[i:], sep):
			return i
		case s[i] == '(':
			depth++
		case s[i] == ')':
			depth--
		}
		i++
	}
	return -1
}

// topSplit cuts s at every comma outside quotes and parentheses, and trims the parts.
func topSplit(s string) []string {
	var out []string
	for {
		n := topIndex(s, ",")
		if n < 0 {
			return append(out, strings.TrimSpace(s))
		}
		out = append(out, strings.TrimSpace(s[:n]))
		s = s[n+1:]
	}
}

// name is one identifier as pg_dump writes a role or a column: bare in lower case, or quoted.
func name(s string) bool {
	if s == "" {
		return false
	}
	if s[0] == '"' {
		return len(s) > 2 && quoted(s, 0) == len(s) && s[len(s)-1] == '"'
	}
	for i := range len(s) {
		if !identByte(s[i]) {
			return false
		}
	}
	return true
}

// privileges are all the rights that ALL stands for, by the kind of object, in PostgreSQL 18.
func privileges(kind string) []string {
	switch kind {
	case "TABLE":
		return []string{"SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER", "MAINTAIN"}
	case "COLUMN":
		return []string{"SELECT", "INSERT", "UPDATE", "REFERENCES"}
	case "SEQUENCE":
		return []string{"USAGE", "SELECT", "UPDATE"}
	case "FUNCTION", "PROCEDURE", "ROUTINE":
		return []string{"EXECUTE"}
	case "SCHEMA":
		return []string{"USAGE", "CREATE"}
	case "DATABASE":
		return []string{"CREATE", "TEMPORARY", "CONNECT"}
	case "TYPE", "DOMAIN", "LANGUAGE", "FOREIGN SERVER", "FOREIGN DATA WRAPPER":
		return []string{"USAGE"}
	case "TABLESPACE":
		return []string{"CREATE"}
	case "PARAMETER":
		return []string{"SET", "ALTER SYSTEM"}
	}
	return nil
}

// splitGrant cuts a GRANT on objects into single rights. ok is false for every other statement, a membership among them, and for a
// GRANT whose shape it does not know in every part.
func splitGrant(st string) ([]right, bool) {
	body, ok := strings.CutPrefix(st, "GRANT ")
	if !ok {
		return nil, false
	}
	body, ok = strings.CutSuffix(body, ";")
	if !ok {
		return nil, false
	}
	on := topIndex(body, " ON ")
	if on < 0 {
		return nil, false
	}
	list, rest := body[:on], body[on+len(" ON "):]
	to := topIndex(rest, " TO ")
	if to < 0 {
		return nil, false
	}
	object, grantee := rest[:to], rest[to+len(" TO "):]
	grantee, option := strings.CutSuffix(grantee, " WITH GRANT OPTION")
	if !name(grantee) || topIndex(object, " TO ") >= 0 {
		return nil, false
	}
	kind, _, _ := strings.Cut(object, " ")
	for _, two := range []string{"FOREIGN SERVER", "FOREIGN DATA WRAPPER"} {
		if strings.HasPrefix(object, two+" ") {
			kind = two
		}
	}
	all := privileges(kind)
	if all == nil || kind == "COLUMN" {
		return nil, false
	}
	var out []right
	for _, item := range topSplit(list) {
		word, columns := item, []string{""}
		of := all
		if p := strings.IndexByte(item, '('); p >= 0 {
			inner, closed := strings.CutSuffix(item[p+1:], ")")
			if !closed || kind != "TABLE" {
				return nil, false
			}
			word, columns, of = strings.TrimSpace(item[:p]), topSplit(inner), privileges("COLUMN")
			for _, c := range columns {
				if !name(c) {
					return nil, false
				}
			}
		}
		words := []string{word}
		switch {
		case word == "ALL" || word == "ALL PRIVILEGES":
			words = of
		case !contains(of, word):
			return nil, false
		}
		for _, c := range columns {
			for _, w := range words {
				out = append(out, right{role: grantee, object: object, column: c, priv: w, option: option})
			}
		}
	}
	return out, len(out) > 0
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
