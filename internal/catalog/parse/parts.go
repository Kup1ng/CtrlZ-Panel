package parse

import (
	"strconv"
	"strings"
)

// Parts reads the manifest of a split list and returns the number of its parts. Each line that is not empty names one part,
// "<stem><n>.txt", bare or at the end of a path or an address, and the numbers are 1 to n with none missing, n at most bound.
// A name may stand twice: it is one part. Only the number is taken from a line: what is asked for is built from the registry, so a manifest cannot
// send the fetch anywhere. Any other line refuses the manifest, because a form nobody has seen must not be half read.
func Parts(b []byte, stem string, bound int) (int, error) {
	seen := map[int]bool{}
	highest := 0
	for _, line := range strings.Split(strings.TrimPrefix(string(b), "\ufeff"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.ContainsAny(line, " \t") {
			return 0, fail(CodeText, 0, "a manifest line is not one name")
		}
		num, ok := strings.CutPrefix(line[strings.LastIndexByte(line, '/')+1:], stem)
		if ok {
			num, ok = strings.CutSuffix(num, ".txt")
		}
		n, err := strconv.Atoi(num)
		// Atoi also reads "+1" and "01", which name no file of the list.
		if !ok || err != nil || n < 1 || n > bound || strconv.Itoa(n) != num {
			return 0, fail(CodeText, 0, "a manifest line names no part")
		}
		seen[n] = true
		if n > highest {
			highest = n
		}
	}
	if highest == 0 || len(seen) != highest {
		return 0, fail(CodeText, 0, "a manifest names no part or has a gap")
	}
	return highest, nil
}
