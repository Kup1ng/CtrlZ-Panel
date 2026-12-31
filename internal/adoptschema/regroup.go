package adoptschema

import "strings"

// A CHECK of a table does not come out of pg_dump the same after a restore when a BETWEEN is the first operand of an AND. The server
// keeps `x BETWEEN 1 AND 8 AND y` as an AND inside an AND and prints it as `(((x >= 1) AND (x <= 8)) AND y)`; reading that text back,
// its parser appends to a left operand that is already an AND, and the restored database prints `((x >= 1) AND (x <= 8) AND y)`. The
// two mean the same. The clean database of the rehearsal is made by the migrations and the live one is restored, so without this every
// healthy conversion would be refused for schema_drift, and the window's copy, which is not restored, would not hash like the
// rehearsal's (p7-panel-convert 8 check 7).
//
// Exactly that one regrouping is undone, and only in the CHECK of a CREATE TABLE, where it was found: a restore never flattens a right
// operand or an OR chain here, and a policy, a view or a function body that differs stays a difference.

// regroupChecks rewrites every CHECK of a CREATE TABLE statement as a restore would print it. Any other statement is returned as it is.
func regroupChecks(st string) string {
	if !strings.HasPrefix(st, "CREATE TABLE ") {
		return st
	}
	const word = " CHECK ("
	var b strings.Builder
	for i := 0; i < len(st); {
		if end := quoted(st, i); end > i {
			b.WriteString(st[i:end])
			i = end
			continue
		}
		if strings.HasPrefix(st[i:], word) {
			open := i + len(word) - 1
			if end := group(st, open); end > 0 {
				b.WriteString(st[i:open])
				b.WriteString(joinFirstAnd(st[open:end]))
				i = end
				continue
			}
		}
		b.WriteByte(st[i])
		i++
	}
	return b.String()
}

// group is the index after the parenthesis that closes the one at s[open], and -1 when none does.
func group(s string, open int) int {
	depth := 0
	for i := open; i < len(s); {
		if end := quoted(s, i); end > i {
			i = end
			continue
		}
		switch s[i] {
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return i + 1
			}
		}
		i++
	}
	return -1
}

// andChain says that s, the inside of a pair of parentheses, joins its operands by AND and by no OR.
func andChain(s string) bool { return topIndex(s, " AND ") >= 0 && topIndex(s, " OR ") < 0 }

// joinFirstAnd takes one parenthesised expression and, at every depth, turns `((p AND q) AND r)` into `(p AND q AND r)`.
func joinFirstAnd(expr string) string {
	inner := expr[1 : len(expr)-1]
	var b strings.Builder
	for i := 0; i < len(inner); {
		if end := quoted(inner, i); end > i {
			b.WriteString(inner[i:end])
			i = end
			continue
		}
		if inner[i] == '(' {
			if end := group(inner, i); end > 0 {
				b.WriteString(joinFirstAnd(inner[i:end]))
				i = end
				continue
			}
		}
		b.WriteByte(inner[i])
		i++
	}
	s := b.String()
	if strings.HasPrefix(s, "(") && andChain(s) {
		if end := group(s, 0); end > 0 && strings.HasPrefix(s[end:], " AND ") && andChain(s[1:end-1]) {
			s = s[1:end-1] + s[end:]
		}
	}
	return "(" + s + ")"
}
