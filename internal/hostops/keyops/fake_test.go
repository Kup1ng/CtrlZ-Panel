package keyops

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// The fake host of the key commands: real key files derived by package keyring, stored values as key numbers, containers that
// hold the file they were started with, and a kill after any one change.

type value struct {
	column string
	n      uint16
	tenant string
	// lost: the key of its number that is in the file does not open it (a key made again after a total loss).
	lost bool
}

type killed struct{}

type fake struct {
	t     *testing.T
	root  []byte
	files map[string][]byte
	// written is when each key file was written: every write gives a time of its own, as a file system does.
	written map[string]time.Time
	writes  int
	pubs    map[string][]byte
	values  map[string][]value
	record  map[string][]byte
	// loaded is the key file each service holds since it was last started.
	loaded map[string]map[string][]byte
	notes  []string
	// noted is whether this invocation wrote an audit note; a key file is not written without one.
	noted bool
	// secrets is the key file of each domain in the newest backup.
	secrets  map[string][]byte
	setUp    bool
	now      time.Time
	step     int
	killAt   int
	calls    []string
	fail     map[string]error
	writeNew bool // the api seals one new value after every change, under the newest key of what it holds
	// seen is every key file ever written, for the canary.
	seen [][]byte
	// temps is how many leftovers of interrupted key writes lie in the secrets directory.
	temps int
	// linksMayEnd: the run under test was told to end claim links, so their line may leave the file.
	linksMayEnd bool
}

var testRoot = bytes.Repeat([]byte{0x5a}, 32)

func newFake(t *testing.T) *fake {
	f := &fake{
		t: t, root: testRoot, files: map[string][]byte{}, written: map[string]time.Time{}, pubs: map[string][]byte{},
		values: map[string][]value{}, record: map[string][]byte{},
		loaded: map[string]map[string][]byte{}, secrets: map[string][]byte{}, setUp: true, fail: map[string]error{},
		now: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
	}
	for _, d := range keyring.Domains() {
		f.setFile(d, f.derive(d, 1))
		p, _ := ProfileOf(d)
		for _, s := range p.Services {
			f.start(s, d)
		}
	}
	return f
}

func (f *fake) derive(domain string, numbers ...uint16) []byte {
	f.t.Helper()
	root := secret.NewBytes(f.root)
	defer root.Wipe()
	text, err := keyring.FileText(root, domain, numbers...)
	if err != nil {
		f.t.Fatal(err)
	}
	return append([]byte(nil), text.Reveal()...)
}

func (f *fake) setFile(domain string, text []byte) {
	f.files[domain] = text
	f.writes++
	f.written[domain] = f.now.Add(-48*time.Hour - time.Duration(f.writes))
	f.seen = append(f.seen, text)
}

func (f *fake) start(service, domain string) {
	if f.loaded[service] == nil {
		f.loaded[service] = map[string][]byte{}
	}
	f.loaded[service][domain] = f.files[domain]
}

func (f *fake) numbers(domain string, text []byte) []uint16 {
	f.t.Helper()
	n, err := keyring.FileNumbers(domain, text)
	if err != nil {
		f.t.Fatal(err)
	}
	return n
}

func (f *fake) newest(domain string, text []byte) uint16 {
	n := f.numbers(domain, text)
	return n[len(n)-1]
}

// sealerOf is the running service that seals, signs or tags under a domain, and openersOf those that open or verify what it
// made. They are stated here on their own, so that the order of the profiles is judged against them and not against itself.
func sealerOf(domain string) string {
	switch domain {
	case keyring.DomainAdminTOTP, keyring.DomainSMSCred, keyring.DomainAdminMAC, keyring.DomainInviteSign:
		return "admin"
	}
	return "api"
}

func openersOf(domain string) []string {
	switch domain {
	case keyring.DomainSMSCred, keyring.DomainOTPDelivery:
		return []string{"worker"}
	case keyring.DomainAdminTOTP, keyring.DomainAdminMAC:
		return []string{"admin"}
	}
	return []string{"api"}
}

// effect marks one change of the host done, lets the stack work, and stops the run when this is the change to die after.
func (f *fake) effect(call string) {
	f.calls = append(f.calls, call)
	f.check(call)
	if f.writeNew {
		for d := range f.values {
			p, _ := ProfileOf(d)
			held := f.loaded[sealerOf(d)][d]
			if p.Rewrap == RewrapNone || held == nil || len(f.values[d]) == 0 {
				continue
			}
			f.values[d] = append(f.values[d], value{column: f.values[d][0].column, n: f.newest(d, held), tenant: "c"})
		}
	}
	f.step++
	if f.step == f.killAt {
		panic(killed{})
	}
}

// check holds what must be true after every change: no stored value names a key that left its file, and every service that
// opens a domain holds the number that the service which seals it uses, or what is made now is refused or ended for good.
func (f *fake) check(call string) {
	for _, d := range keyring.Domains() {
		held := f.loaded[sealerOf(d)][d]
		if held == nil {
			continue
		}
		n := f.newest(d, held)
		for _, s := range openersOf(d) {
			if have := f.loaded[s][d]; have != nil && !slices.Contains(f.numbers(d, have), n) {
				f.t.Errorf("after %s: %s seals under key %d of %s, which %s does not hold", call, sealerOf(d), n, d, s)
			}
		}
	}
	for d, vs := range f.values {
		if f.files[d] == nil {
			continue
		}
		have := f.numbers(d, f.files[d])
		for _, v := range vs {
			if !v.lost && !slices.Contains(have, v.n) && !(f.linksMayEnd && v.column == claimColumn) {
				f.t.Errorf("after %s: a value of %s names key %d, which is gone from the file %v", call, d, v.n, have)
			}
		}
	}
}

func (f *fake) KeyFile(domain string) (secret.Bytes, time.Time, error) {
	text, ok := f.files[domain]
	if !ok {
		return secret.Bytes{}, time.Time{}, os.ErrNotExist
	}
	return secret.NewBytes(text), f.written[domain], nil
}

func (f *fake) WriteKeyFile(domain string, text secret.Bytes) error {
	if err := f.fail["write"]; err != nil {
		return err
	}
	if !f.noted {
		f.t.Errorf("kek_%s was written with no audit note before it in this run", domain)
	}
	f.setFile(domain, append([]byte(nil), text.Reveal()...))
	f.effect("write " + domain)
	return nil
}

func (f *fake) WritePublic(domain string, text []byte) error {
	f.pubs[domain] = append([]byte(nil), text...)
	f.effect("public " + domain)
	return nil
}

func (f *fake) Root() (secret.Bytes, error) {
	if f.root == nil {
		return secret.Bytes{}, os.ErrNotExist
	}
	return secret.NewBytes(f.root), nil
}

func (f *fake) Rows(context.Context) (Rows, error) {
	if err := f.fail["rows"]; err != nil {
		return Rows{}, err
	}
	var r Rows
	for d, vs := range f.values {
		for _, v := range vs {
			r.Add(d, v.n, v.column, 1)
		}
	}
	return r, nil
}

func (f *fake) Record(domain string) (Record, error) {
	if err := f.fail["record"]; err != nil {
		return Record{}, err
	}
	var r Record
	if b := f.record[domain]; b != nil {
		if err := json.Unmarshal(b, &r); err != nil {
			f.t.Fatal(err)
		}
	}
	return r, nil
}

func (f *fake) SaveRecord(domain string, r Record) error {
	b, err := json.Marshal(r)
	if err != nil {
		f.t.Fatal(err)
	}
	f.record[domain] = b
	f.effect("record " + domain)
	return nil
}

func (f *fake) Note(_ context.Context, event, domain string, n uint16) error {
	if err := f.fail["note"]; err != nil {
		return err
	}
	f.noted = true
	f.notes = append(f.notes, event+" "+domain+" "+list([]uint16{n}))
	f.effect("note " + domain)
	return nil
}

func (f *fake) Recreate(_ context.Context, service string) error {
	if err := f.fail["recreate"]; err != nil {
		return err
	}
	for d := range f.loaded[service] {
		f.start(service, d)
	}
	f.effect("recreate " + service)
	return nil
}

func (f *fake) Rewrap(_ context.Context, domain string, how Rewrap) error {
	if err := f.fail["rewrap"]; err != nil {
		return err
	}
	// A one-off container reads the file as it is now.
	have := f.numbers(domain, f.files[domain])
	failed := false
	for i, v := range f.values[domain] {
		if v.lost || !slices.Contains(have, v.n) {
			failed = true
			continue
		}
		if v.column == "sms_outbox.params_ct" {
			continue
		}
		f.values[domain][i].n = have[len(have)-1]
	}
	f.effect("rewrap " + domain)
	if failed {
		return errors.New("some values could not be opened")
	}
	return nil
}

func (f *fake) Probe(context.Context) error { return f.fail["probe"] }

// Opens answers as the containers do: it opens what a container can read, with the file as it is now.
func (f *fake) Opens(_ context.Context, domain string) (map[uint16]Opened, error) {
	if err := f.fail["opens"]; err != nil {
		return nil, err
	}
	have := f.numbers(domain, f.files[domain])
	out := map[uint16]Opened{}
	for _, v := range f.values[domain] {
		if !opensColumn(v.column) {
			continue
		}
		c := out[v.n]
		c.Total++
		if !v.lost && slices.Contains(have, v.n) {
			c.Open++
		}
		out[v.n] = c
	}
	return out, nil
}

func (f *fake) CleanTemp() (int, error) {
	n := f.temps
	f.temps = 0
	return n, f.fail["clean"]
}

// GiveUp clears the values under n that do not open, one tenant at a time, as the key tool does. The admin command discards
// only the credentials that wait for a confirmation.
func (f *fake) GiveUp(_ context.Context, domain string, how Lost, n uint16) error {
	if err := f.fail["giveup"]; err != nil {
		return err
	}
	have := f.numbers(domain, f.files[domain])
	var tenants []string
	named, opened := 0, 0
	for _, v := range f.values[domain] {
		if v.n != n {
			continue
		}
		named++
		if !v.lost && slices.Contains(have, v.n) {
			opened++
		} else if !slices.Contains(tenants, v.tenant) {
			tenants = append(tenants, v.tenant)
		}
	}
	if named > 0 && named == opened {
		return errors.New("they are not lost")
	}
	for _, tenant := range tenants {
		f.values[domain] = slices.DeleteFunc(f.values[domain], func(v value) bool {
			if how == LostAdmin && v.column != "sms_gateways.credentials_pending_ct" {
				return false
			}
			return v.n == n && v.tenant == tenant && (v.lost || !slices.Contains(have, v.n))
		})
		f.notes = append(f.notes, "key.declared_lost "+domain+" "+tenant)
		f.effect("giveup " + domain + " " + tenant)
		if err := f.fail["giveup-after-one"]; err != nil {
			return err
		}
	}
	return nil
}

func (f *fake) SaveSecrets(context.Context) (bool, error) {
	if err := f.fail["backup"]; err != nil {
		return true, err
	}
	if !f.setUp {
		return false, nil
	}
	for d, text := range f.files {
		f.secrets[d] = text
	}
	f.effect("backup")
	return true, nil
}

func (f *fake) Now() time.Time { return f.now }

// run is one invocation of rekey, ended by a kill when killAt says so.
func (f *fake) run(o Options) (out Outcome, err error, died bool) {
	f.noted = false
	defer func() {
		if p := recover(); p != nil {
			if _, ok := p.(killed); !ok {
				panic(p)
			}
			died = true
		}
	}()
	out, err = Rekey(context.Background(), f, o)
	return out, err, false
}

// noKeys fails when text holds a key line or the root of any file the fake has had.
func (f *fake) noKeys(what, text string) {
	f.t.Helper()
	for _, file := range f.seen {
		for _, line := range strings.Split(string(file), "\n") {
			if _, key, ok := strings.Cut(line, " "); ok && !strings.HasPrefix(line, "#") && strings.Contains(text, key) {
				f.t.Errorf("%s holds a key", what)
				return
			}
		}
	}
	if strings.Contains(text, string(testRoot)) {
		f.t.Errorf("%s holds the root", what)
	}
}
