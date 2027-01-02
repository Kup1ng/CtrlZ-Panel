package restore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
)

// SealedColumn is a column that holds a keyring ciphertext, and the domain whose key file opens it. The key number sits in bytes 3 and 4 of the value
// (keyring.KeyNumber), which is all step 8 reads: no key is used, no value is opened.
type SealedColumn struct{ Table, Column, Domain string }

// SealedColumns is the table of 9.6 step 8. A test holds it to every `*_ct` column of migrations/catalog/restore.yaml: a new sealed column that is
// in neither this list nor SealedExcluded fails the test, so a restore cannot forget one.
func SealedColumns() []SealedColumn {
	return []SealedColumn{
		{"endpoints", "doh_token_ct", keyring.DomainDOHToken},
		{"endpoints", "claim_link_ct", keyring.DomainDOHToken},
		{"users", "totp_secret_ct", keyring.DomainUserTOTP},
		{"admin_users", "totp_secret_ct", keyring.DomainAdminTOTP},
		{"otp_challenges", "delivery_ct", keyring.DomainOTPDelivery},
		{"sms_gateways", "credentials_ct", keyring.DomainSMSCred},
		{"sms_gateways", "credentials_pending_ct", keyring.DomainSMSCred},
		{"sms_outbox", "params_ct", keyring.DomainSMSCred},
	}
}

// SealedExcluded are the `*_ct` columns that are not keyring ciphertexts, with the reason: they are sealed to a public key, so no kek_ file opens them.
func SealedExcluded() map[string]string {
	return map[string]string{
		"certificates.wrapped_key_ct": "HPKE to the intake key of the node (internal/intakeseal), not a key ring value",
		"certificates.web_key_ct":     "a generated copy of wrapped_key_ct for the panel and admin rows (0186), not a key ring value",
		"acme_accounts.key_ct":        "HPKE to acme_key (internal/acme/seal.go), not a key ring value",
		"acme_accounts.eab_hmac_ct":   "HPKE to acme_key (internal/acme/seal.go), not a key ring value",
	}
}

func isSQLName(s string) bool {
	if s == "" || len(s) > 63 {
		return false
	}
	for _, r := range s {
		if !(r == '_' || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
}

// KeyNumbersSQL reads, as superuser, how many values of each column carry each key number. Names come from the table above, never from input.
func KeyNumbersSQL() string {
	var parts []string
	for _, c := range SealedColumns() {
		if !isSQLName(c.Table) || !isSQLName(c.Column) {
			continue
		}
		parts = append(parts, fmt.Sprintf("SELECT 'kn|%s|%s.%s|' || n || '|' || count(*) FROM (SELECT get_byte(%s, 3) * 256 + get_byte(%s, 4) AS n FROM ctrlz.%s WHERE %s IS NOT NULL AND length(%s) >= 5) s GROUP BY n",
			c.Domain, c.Table, c.Column, c.Column, c.Column, c.Table, c.Column, c.Column))
	}
	return strings.Join(parts, "\nUNION ALL\n") + ";\n"
}

type keyUse struct {
	n    uint16
	rows int64
	cols []string
}

// parseKeyNumbers reads the output of KeyNumbersSQL into the numbers each domain's rows name.
func parseKeyNumbers(out string) (map[string][]keyUse, error) {
	byDom := map[string]map[uint16]*keyUse{}
	for _, ln := range strings.Split(out, "\n") {
		ln = strings.TrimSpace(ln)
		if !strings.HasPrefix(ln, "kn|") {
			continue
		}
		f := strings.Split(ln, "|")
		if len(f) != 5 {
			return nil, errors.New("the key number query answered a line that does not read")
		}
		n, err := strconv.ParseUint(f[3], 10, 16)
		if err != nil {
			return nil, errors.New("the key number query answered a number that does not read")
		}
		rows, err := strconv.ParseInt(f[4], 10, 64)
		if err != nil || !keyring.ValidDomain(f[1]) {
			return nil, errors.New("the key number query answered a line that does not read")
		}
		m := byDom[f[1]]
		if m == nil {
			m = map[uint16]*keyUse{}
			byDom[f[1]] = m
		}
		u := m[uint16(n)]
		if u == nil {
			u = &keyUse{n: uint16(n)}
			m[uint16(n)] = u
		}
		u.rows += rows
		u.cols = append(u.cols, f[2])
	}
	out2 := map[string][]keyUse{}
	for d, m := range byDom {
		for _, u := range m {
			out2[d] = append(out2[d], *u)
		}
		sort.Slice(out2[d], func(i, j int) bool { return out2[d][i].n < out2[d][j].n })
	}
	return out2, nil
}

// secretsNewestFirst are the `secrets` lines of the catalog, newest first.
func secretsNewestFirst(lines []catalog.Line) []catalog.Line {
	var out []catalog.Line
	for _, l := range lines {
		if l.Kind == catalog.KindSecrets {
			out = append(out, l)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].N > out[j].N })
	return out
}

// RestoreKeyLines is the key-line half of step 8 (p7-admin-ops 9.6, as built in 9.13 item 17). For each key domain with stored ciphertext it compares
// the numbers the rows name with the numbers of the live key file; a missing number below the newest is looked up in the `secrets` objects, newest
// first, and its line is put back and stays. The run prints the domain, the number, the rows under it and the host command that ends it; it
// does not rekey and does not take the line out itself. A number that no object holds, or that lies above the newest line, is printed and fails
// nothing. It returns the number of lines put back.
func (h *RealHost) RestoreKeyLines(ctx context.Context) (int, error) {
	return h.restoreKeyLines(ctx, "")
}

// restoreKeyLines is RestoreKeyLines with the run that it counts for. With a run id the lines are written in a ledger beside restore.json before they are put
// back, and a line that is in place and in the ledger counts again, so a kill between the putting and the save of the step does not lose the count that the signed
// audit row and the ops_runs detail carry for good (C1R-r5).
func (h *RealHost) restoreKeyLines(ctx context.Context, runID string) (int, error) {
	ledger := newKeyLedger(h.Ops, runID)
	out, err := h.psql().RunScript(ctx, KeyNumbersSQL())
	if err != nil {
		return 0, err
	}
	uses, err := parseKeyNumbers(out)
	if err != nil {
		return 0, err
	}
	c := h.secretsCfg()
	lookup, closeLookup := h.olderKeyLines(ctx, c)
	defer closeLookup()
	doms := make([]string, 0, len(uses))
	for d := range uses {
		doms = append(doms, d)
	}
	sort.Strings(doms)
	put := 0
	for _, d := range doms {
		path := filepath.Join(c.Dir, keyring.FileName(d))
		text, err := os.ReadFile(path)
		if err != nil {
			h.say("keys: %s: the key file is not on this server, so the numbers its rows name were not compared", d)
			continue
		}
		have, err := keyring.FileNumbers(d, text)
		clear(text)
		if err != nil {
			h.say("keys: %s: the key file does not read, so the numbers its rows name were not compared", d)
			continue
		}
		hv := map[uint16]bool{}
		for _, n := range have {
			hv[n] = true
		}
		newest := have[len(have)-1]
		for _, u := range uses[d] {
			if hv[u.n] {
				if ledger.has(d, u.n) {
					put++
				}
				continue
			}
			if u.n > newest {
				h.say("keys: %s: %d rows name key %d, which is above the newest line of the key file (%d); nothing was put back (derive it from kek_root on the offline machine: ctrlz-admin keys derive)", d, u.rows, u.n, newest)
				continue
			}
			ln, ok := lookup(d, u.n)
			if !ok {
				h.say("keys: %s: %d rows name key %d and no secrets object holds it (derive it from kek_root on the offline machine: ctrlz-admin keys derive)", d, u.rows, u.n)
				continue
			}
			if err := ledger.add(d, u.n); err != nil {
				clear(ln)
				return put, err
			}
			err := h.putKeyLine(c, d, ln)
			clear(ln) // the copy of a retired key line made by FileLine
			if err != nil {
				return put, err
			}
			put++
			h.say("keys: %s: key line %d put back below the newest (%d rows). Finish it with `sudo ctrlz rekey %s`: it takes the line out once no row names it. Never take it out by hand: rows still need it", d, u.n, u.rows, d)
		}
	}
	return put, nil
}

// putKeyLine adds line to the key file of the domain by a temporary name and a rename. The file is read again here, so a line added a moment ago is kept.
func (h *RealHost) putKeyLine(c SecretsConfig, domain string, line []byte) error {
	root, err := os.OpenRoot(c.Dir)
	if err != nil {
		return err
	}
	defer root.Close()
	name := keyring.FileName(domain)
	// One read of the file's size, so no earlier array of a growing buffer keeps key lines that nothing wipes (C1R-SEC-6).
	fi, err := root.Stat(name)
	if err != nil {
		return err
	}
	if fi.Size() > 1<<20 {
		return errors.New("the key file is over its size limit")
	}
	text, err := root.ReadFile(name)
	if err != nil {
		return err
	}
	defer clear(text)
	next, err := keyring.AddFileLine(domain, text, line)
	if err != nil {
		return fmt.Errorf("the key line of %s could not be added: %w", domain, err)
	}
	defer clear(next)
	return writeRooted(root, name, next, 0o444)
}

// DropRestoredKeyLines takes out again the lines that step 8 of the run put back, as its ledger names them, and then removes the ledger. It
// is for the way back to the data of before the restore: that data never needed them, and a line that stays is a retired key, perhaps one
// that was rotated away because it was exposed, that opens values again. A line that is not there was never put (the ledger entry is
// written first). The ledger stays while one line cannot be taken out, and the error names that line.
func (h *RealHost) DropRestoredKeyLines(runID string) error {
	ledger := newKeyLedger(h.Ops, runID)
	if len(ledger.have) == 0 {
		return nil
	}
	var errs []error
	byDomain := map[string][]uint16{}
	for e := range ledger.have {
		d, num, ok := strings.Cut(e, " ")
		n, err := strconv.ParseUint(num, 10, 16)
		if !ok || err != nil || !keyring.ValidDomain(d) {
			errs = append(errs, errors.New("the key ledger holds an entry that does not read"))
			continue
		}
		byDomain[d] = append(byDomain[d], uint16(n))
	}
	doms := make([]string, 0, len(byDomain))
	for d := range byDomain {
		doms = append(doms, d)
	}
	sort.Strings(doms)
	c := h.secretsCfg()
	for _, d := range doms {
		slices.Sort(byDomain[d])
		dropped, err := dropKeyLines(c, d, byDomain[d])
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", d, err))
		}
		for _, n := range dropped {
			h.say("keys: %s: key line %d, which this restore had put back, is taken out again", d, n)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	return os.Remove(ledger.path)
}

// dropKeyLines removes the lines of the numbers from the key file of the domain, in one write by a temporary name and a rename, and answers
// which were there. The newest line seals new values, and a restore never puts one, so it is never taken out.
func dropKeyLines(c SecretsConfig, domain string, nums []uint16) (dropped []uint16, err error) {
	root, err := os.OpenRoot(c.Dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	name := keyring.FileName(domain)
	fi, err := root.Stat(name)
	if err != nil {
		return nil, err
	}
	if fi.Size() > 1<<20 {
		return nil, errors.New("the key file is over its size limit")
	}
	text, err := root.ReadFile(name)
	if err != nil {
		return nil, err
	}
	defer clear(text)
	have, err := keyring.FileNumbers(domain, text)
	if err != nil {
		return nil, errors.New("the key file does not read")
	}
	var refused error
	var lines [][]byte
	defer func() {
		for _, l := range lines {
			clear(l)
		}
	}()
	for _, n := range nums {
		line, ok := keyring.FileLine(text, n)
		if !ok {
			continue
		}
		lines = append(lines, line)
		if n >= have[len(have)-1] {
			refused = fmt.Errorf("key %d is the newest line of the key file, which seals new values", n)
			lines = lines[:len(lines)-1]
			clear(line)
			continue
		}
		dropped = append(dropped, n)
	}
	if len(dropped) == 0 {
		return nil, refused
	}
	// Split gives parts of text itself, so Join makes the only other copy of the key lines.
	var keep [][]byte
	for _, ln := range bytes.Split(text, []byte("\n")) {
		if !slices.ContainsFunc(lines, func(l []byte) bool { return bytes.Equal(bytes.TrimSpace(ln), l) }) {
			keep = append(keep, ln)
		}
	}
	next := bytes.Join(keep, []byte("\n"))
	defer clear(next)
	if _, err := keyring.FileNumbers(domain, next); err != nil {
		return nil, errors.New("the key file without the lines would not read")
	}
	if err := writeRooted(root, name, next, 0o444); err != nil {
		return nil, err
	}
	return dropped, refused
}

// olderKeyLines looks a key line up in the `secrets` objects of the catalog, newest first. The objects are opened once, in memory, and wiped by the returned
// function; one that does not open is skipped and said so. Step 8 puts what it finds back in the key file, and the rehearsal's check 6 uses it in memory only.
func (h *RealHost) olderKeyLines(ctx context.Context, c SecretsConfig) (lookup func(domain string, n uint16) ([]byte, bool), closeFn func()) {
	opened := map[int64]*SecretsSet{}
	closeFn = func() {
		for _, s := range opened {
			if s != nil {
				s.Wipe()
			}
		}
	}
	old := secretsNewestFirst(h.Lines)
	lookup = func(domain string, n uint16) ([]byte, bool) {
		if c.OpenLine == nil {
			return nil, false
		}
		for _, l := range old {
			s, ok := opened[l.N]
			if !ok {
				var err error
				if s, err = c.OpenLine(ctx, l); err != nil {
					h.say("keys: the secrets object of catalog line %d does not open, so it is skipped", l.N)
					s = nil
				}
				opened[l.N] = s
			}
			if s == nil {
				continue
			}
			if b, ok := s.Entries["secrets/"+keyring.FileName(domain)]; ok {
				if ln, ok := keyring.FileLine(b.Reveal(), n); ok {
					return ln, true
				}
			}
		}
		return nil, false
	}
	return lookup, closeFn
}

// keyLedger remembers which lines this restore put back, in a file named by its run id beside restore.json. The entry is written before the line is put, and
// the number a restore reports is the entries whose line is in the key file, so a kill at any point in between gives the same count after the run is done again.
// Domain names and key numbers only; no key line is ever written here.
type keyLedger struct {
	path string
	have map[string]bool
}

func newKeyLedger(ops, runID string) *keyLedger {
	l := &keyLedger{have: map[string]bool{}}
	if ops == "" || runID == "" || strings.ContainsAny(runID, `/\.`) {
		return l
	}
	l.path = filepath.Join(ops, KeyLedgerPrefix+runID)
	if b, err := os.ReadFile(l.path); err == nil {
		for _, ln := range strings.Split(string(b), "\n") {
			if ln = strings.TrimSpace(ln); ln != "" {
				l.have[ln] = true
			}
		}
	}
	return l
}

// KeyLedgerPrefix is the start of the name of a key ledger in the ops directory; a new restore removes the ones of earlier runs with its archive of the old record.
const KeyLedgerPrefix = "restore-keylines-"

func ledgerKey(domain string, n uint16) string { return domain + " " + strconv.Itoa(int(n)) }

func (l *keyLedger) has(domain string, n uint16) bool { return l.have[ledgerKey(domain, n)] }

func (l *keyLedger) add(domain string, n uint16) error {
	k := ledgerKey(domain, n)
	if l.have[k] {
		return nil
	}
	l.have[k] = true
	if l.path == "" {
		return nil
	}
	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.WriteString(k + "\n")
	if serr := f.Sync(); werr == nil {
		werr = serr
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return werr
}
