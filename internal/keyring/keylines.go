package keyring

import (
	"bytes"
	"errors"
	"sort"
	"strconv"

	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// The helpers below are for the restore of a server (p7-admin-ops 9.6 step 8): rows may name a key number that the key file of a domain no longer
// has, and the host puts that one line back from an older `secrets` object. They read and write the text of a key file only; no key is derived
// or opened here, and no error carries a key.

// FileNumbers is the key numbers a key file holds, ascending, after the file has parsed as a whole (the header names the domain, every key is 32
// bytes, no number twice).
func FileNumbers(domain string, text []byte) ([]uint16, error) {
	// NewBytes copies, so a second copy here would be one more array of key lines that nothing wipes; the one it makes is wiped on the way out.
	sb := secret.NewBytes(text)
	defer sb.Wipe()
	keys, err := parseFile(domain, sb)
	if err != nil {
		return nil, err
	}
	out := make([]uint16, len(keys))
	for i, k := range keys {
		out[i] = k.n
		k.k.Wipe()
	}
	return out, nil
}

// FileLine is a copy of the line of number n in a key file ("N base64url"), without its line end. ok is false when the file has no such number. The copy is
// a key line, so it is a byte slice for the caller to wipe and never a string, which nothing can zero (C1R-SEC-r2-5).
func FileLine(text []byte, n uint16) (line []byte, ok bool) {
	want := strconv.Itoa(int(n))
	for _, ln := range bytes.Split(text, []byte("\n")) {
		ln = bytes.TrimSpace(ln)
		if len(ln) == 0 || ln[0] == '#' {
			continue
		}
		num, _, found := bytes.Cut(ln, []byte(" "))
		if found && string(num) == want {
			return append([]byte(nil), ln...), true
		}
	}
	return nil, false
}

// LoadTexts builds a Ring from the text of key files held in memory, by domain, as Load does from a directory. The rehearsal opens a value with the key files
// of a `secrets` object this way, so no plain key file is written anywhere for the check (p7-admin-ops 9.10 check 6). Errors name the domain and the line,
// never a key.
func LoadTexts(files map[string][]byte) (*Ring, error) {
	keys := make(map[string][]key, len(files))
	var errs []error
	for d, text := range files {
		if !ValidDomain(d) {
			errs = append(errs, errors.New("keyring: a key file of an unknown domain"))
			continue
		}
		sb := secret.NewBytes(text)
		list, err := parseFile(d, sb)
		sb.Wipe()
		if err != nil {
			errs = append(errs, err)
			continue
		}
		keys[d] = list
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return newRing(keys)
}

// ErrKeyLine is the refusal of AddFileLine.
var ErrKeyLine = errors.New("keyring: the key line cannot be added to this file")

// AddFileLine returns the key file with line added. The line must be a number below the newest of the file and not yet in it, and the result must parse:
// the newest key alone encrypts, so a line above it would change which key seals new values, which a restore never does.
func AddFileLine(domain string, text []byte, line []byte) ([]byte, error) {
	have, err := FileNumbers(domain, text)
	if err != nil {
		return nil, err
	}
	num, _, ok := bytes.Cut(line, []byte(" "))
	if !ok {
		return nil, ErrKeyLine
	}
	n, err := strconv.ParseUint(string(num), 10, 16)
	if err != nil || n == 0 || n >= uint64(have[len(have)-1]) {
		return nil, ErrKeyLine
	}
	i := sort.Search(len(have), func(i int) bool { return uint64(have[i]) >= n })
	if i < len(have) && uint64(have[i]) == n {
		return nil, ErrKeyLine
	}
	out := bytes.TrimRight(append([]byte(nil), text...), "\n")
	out = append(out, '\n')
	out = append(out, line...)
	out = append(out, '\n')
	if _, err := FileNumbers(domain, out); err != nil {
		clear(out)
		return nil, ErrKeyLine
	}
	return out, nil
}

// ErrKeyLineRemoval is the refusal of RemoveFileLines.
var ErrKeyLineRemoval = errors.New("keyring: these key lines cannot be removed from this file")

// RemoveFileLines returns the key file without the lines of the given numbers (8.4 step 5). Every number must be in the file and none may be the
// newest: the newest alone encrypts, and a file whose newest line was taken out would seal new values under an old key without saying so. Comments
// and the header stay as they are, so the file is the one it was minus those lines. No error carries a key.
func RemoveFileLines(domain string, text []byte, numbers []uint16) ([]byte, error) {
	have, err := FileNumbers(domain, text)
	if err != nil {
		return nil, err
	}
	drop := make(map[string]bool, len(numbers))
	for _, n := range numbers {
		i := sort.Search(len(have), func(i int) bool { return have[i] >= n })
		if i >= len(have) || have[i] != n || n == have[len(have)-1] {
			return nil, ErrKeyLineRemoval
		}
		drop[strconv.Itoa(int(n))] = true
	}
	if len(drop) == 0 {
		return nil, ErrKeyLineRemoval
	}
	var out bytes.Buffer
	for _, ln := range bytes.Split(bytes.TrimRight(text, "\n"), []byte("\n")) {
		t := bytes.TrimSpace(ln)
		if len(t) > 0 && t[0] != '#' {
			if num, _, found := bytes.Cut(t, []byte(" ")); found && drop[string(num)] {
				continue
			}
		}
		out.Write(ln)
		out.WriteByte('\n')
	}
	res := append([]byte(nil), out.Bytes()...)
	clear(out.Bytes())
	left, err := FileNumbers(domain, res)
	if err != nil || len(left) != len(have)-len(drop) {
		clear(res)
		return nil, ErrKeyLineRemoval
	}
	return res, nil
}
