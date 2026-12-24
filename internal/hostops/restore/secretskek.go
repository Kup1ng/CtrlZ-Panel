package restore

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
)

// mergeKekFile is what `--secrets` writes for a kek_<domain> file when the server already has one. The object may be older than the live file (a rotation within
// the five minutes between two `secrets` runs, a run that has been failing, an offline copy given with --repo), and replacing the live file with it would destroy
// a key line that sealed rows on this server and that only kek_root, on the offline machine, can derive again (C1R-SEC-r2-2, R2-8). So the result holds every line
// of both: the file whose newest line is higher is the base, and the lines the other has and the base lacks are added below it by keyring.AddFileLine (the newest
// alone encrypts, so the newest line stays the newest of the two). A number that both hold with different bytes is a refusal, since neither can be called the
// right one. kept is the numbers that the server has and the object lacks. The text of a key never reaches an error.
func mergeKekFile(domain string, obj, live []byte) (merged []byte, kept []uint16, err error) {
	on, err := keyring.FileNumbers(domain, obj)
	if err != nil {
		return nil, nil, fmt.Errorf("the object's key file of %s does not read", domain)
	}
	ln, err := keyring.FileNumbers(domain, live)
	if err != nil {
		// A live file that does not parse holds no key to keep; the object replaces it, as a plain replacement would.
		return append([]byte(nil), obj...), nil, nil
	}
	for _, n := range ln {
		if !containsNum(on, n) {
			kept = append(kept, n)
			continue
		}
		a, _ := keyring.FileLine(obj, n)
		b, _ := keyring.FileLine(live, n)
		same := bytes.Equal(a, b)
		clear(a)
		clear(b)
		if !same {
			return nil, nil, fmt.Errorf("the key file of %s has line %d with other bytes on this server than in the object: nothing was replaced", domain, n)
		}
	}
	base, baseNums, other, otherNums := obj, on, live, ln
	if ln[len(ln)-1] > on[len(on)-1] {
		base, baseNums, other, otherNums = live, ln, obj, on
	}
	merged = append([]byte(nil), base...)
	sorted := append([]uint16(nil), otherNums...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	for _, n := range sorted {
		if containsNum(baseNums, n) {
			continue
		}
		line, ok := keyring.FileLine(other, n)
		if !ok {
			clear(merged)
			return nil, nil, errors.New("a key line of " + domain + " could not be read")
		}
		next, aerr := keyring.AddFileLine(domain, merged, line)
		clear(line)
		clear(merged)
		if aerr != nil {
			return nil, nil, fmt.Errorf("the key lines of %s could not be merged", domain)
		}
		merged = next
	}
	return merged, kept, nil
}

func containsNum(list []uint16, n uint16) bool {
	for _, x := range list {
		if x == n {
			return true
		}
	}
	return false
}

// placeKek writes the kek file of one domain from the object over the server's, merged with it. A file that is not there is written as the object has it.
func placeKek(root *os.Root, base string, obj []byte) (kept []uint16, err error) {
	domain := strings.TrimPrefix(base, "kek_")
	live, rerr := root.ReadFile(base)
	if rerr != nil {
		return nil, writeRooted(root, base, obj, 0o444)
	}
	defer clear(live)
	merged, kept, err := mergeKekFile(domain, obj, live)
	if err != nil {
		return nil, err
	}
	defer clear(merged)
	return kept, writeRooted(root, base, merged, 0o444)
}
