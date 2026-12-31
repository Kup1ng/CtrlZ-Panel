package hostops

import (
	"strings"
	"unicode"
)

// Printable is one line for root's terminal or the journal. Notes and refusals of `ctrlz adopt` carry text that others wrote (nodes,
// database objects, file names, lines of a file in a container's volume), and an escape sequence or a line break in it could hide
// or forge the lines around it.
func Printable(line string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, line)
}

// PrintableLines is Printable for a text whose line breaks are its own, such as several errors joined.
func PrintableLines(text string) string {
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		lines[i] = Printable(l)
	}
	return strings.Join(lines, "\n")
}
