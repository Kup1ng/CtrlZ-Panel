package restore

import (
	"context"
	"errors"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
)

// RehearsalKeyFiles is what check 6 of the rehearsal opens values with (p7-admin-ops 9.13 item 17): the kek_<domain> files of the newest `secrets` object, and
// for every key number that the rehearsal's rows name (keyNumbersOut is the answer of KeyNumbersSQL on it) and the newest file lacks below its newest line,
// the line that step 8 would put back from an older object. It all stays in memory: nothing is written to this server's key files, and wipe zeroes the copies.
// A number that no object holds is simply not in the file, so a value under it fails to open, which is what the check should say.
func (h *RealHost) RehearsalKeyFiles(ctx context.Context, keyNumbersOut string) (files map[string][]byte, wipe func(), err error) {
	c := h.secretsCfg()
	if c.Open == nil {
		return nil, func() {}, errors.New("no secrets object is wired")
	}
	set, _, err := c.Open(ctx)
	if err != nil {
		return nil, func() {}, err
	}
	defer set.Wipe()
	files = map[string][]byte{}
	wipe = func() {
		for _, b := range files {
			clear(b)
		}
	}
	for name, b := range set.Entries {
		if base, ok := strings.CutPrefix(name, "secrets/"); ok && kekOK(base) {
			files[strings.TrimPrefix(base, "kek_")] = append([]byte(nil), b.Reveal()...)
		}
	}
	uses, err := parseKeyNumbers(keyNumbersOut)
	if err != nil {
		wipe()
		return nil, func() {}, err
	}
	lookup, closeLookup := h.olderKeyLines(ctx, c)
	defer closeLookup()
	for d, us := range uses {
		text, ok := files[d]
		if !ok {
			continue
		}
		have, nerr := keyring.FileNumbers(d, text)
		if nerr != nil {
			continue
		}
		newest := have[len(have)-1]
		for _, u := range us {
			if containsNum(have, u.n) || u.n > newest {
				continue
			}
			ln, found := lookup(d, u.n)
			if !found {
				continue
			}
			next, aerr := keyring.AddFileLine(d, files[d], ln)
			clear(ln)
			if aerr != nil {
				continue
			}
			clear(files[d])
			files[d] = next
		}
	}
	return files, wipe, nil
}
