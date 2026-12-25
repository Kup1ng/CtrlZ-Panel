package keyops

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// stored puts two tenants' values of a domain under key 1.
func stored(f *fake, domain, column string) {
	f.values[domain] = []value{{column: column, n: 1, tenant: "a"}, {column: column, n: 1, tenant: "b"}, {column: column, n: 1, tenant: "b"}}
}

type rekeyCase struct {
	name, domain string
	seed         func(*fake)
	o            Options
	// want are the numbers of the key file when the rotation is done.
	want []uint16
}

func rekeyCases() []rekeyCase {
	return []rekeyCase{
		{name: "user_totp", domain: keyring.DomainUserTOTP, seed: func(f *fake) { stored(f, keyring.DomainUserTOTP, "users.totp_secret_ct") }, want: []uint16{2}},
		{name: "sms_cred", domain: keyring.DomainSMSCred, seed: func(f *fake) { stored(f, keyring.DomainSMSCred, "sms_gateways.credentials_ct") }, want: []uint16{2}},
		{name: "admin_totp", domain: keyring.DomainAdminTOTP, seed: func(f *fake) { stored(f, keyring.DomainAdminTOTP, "admin_users.totp_secret_ct") }, want: []uint16{2}},
		{name: "invite_sign early", domain: keyring.DomainInviteSign, o: Options{Early: true}, want: []uint16{2}},
		{name: "auth_mac early", domain: keyring.DomainAuthMAC, o: Options{Early: true}, want: []uint16{2}},
		{name: "doh_token, unused", domain: keyring.DomainDOHToken, want: []uint16{2}},
		{name: "otp_delivery early", domain: keyring.DomainOTPDelivery, o: Options{Early: true}, want: []uint16{2}},
		// The command of the compromise page over a key that still waits: run again after a stop it must make no second key.
		// A resume after the key was written derives nothing and must not be refused as the root it came from.
		{name: "admin_mac onto a new root", domain: keyring.DomainAdminMAC, o: Options{NewRoot: true, Early: true},
			seed: func(f *fake) { f.root = bytes.Repeat([]byte{1}, 32) }, want: []uint16{2}},
		{name: "admin_mac new key over a waiting one", domain: keyring.DomainAdminMAC, o: Options{NewKey: true, Early: true},
			seed: func(f *fake) { f.setFile(keyring.DomainAdminMAC, f.derive(keyring.DomainAdminMAC, 1, 2)) }, want: []uint16{3}},
	}
}

// done holds the end of a finished rotation: the wanted keys, every service on them, every value on the newest, the public half of
// the file, the backup equal to the file, and no run left open.
func done(t *testing.T, f *fake, c rekeyCase) {
	t.Helper()
	if got := f.numbers(c.domain, f.files[c.domain]); !slices.Equal(got, c.want) {
		t.Fatalf("kek_%s holds %v, want %v", c.domain, got, c.want)
	}
	p, _ := ProfileOf(c.domain)
	for _, s := range p.Services {
		if !bytes.Equal(f.loaded[s][c.domain], f.files[c.domain]) {
			t.Errorf("%s still holds another kek_%s", s, c.domain)
		}
	}
	for _, v := range f.values[c.domain] {
		if v.n != c.want[len(c.want)-1] {
			t.Errorf("a value of %s is still under key %d", c.domain, v.n)
		}
	}
	if p.HasPublic() {
		want := f.publicOf(c.domain)
		if !bytes.Equal(f.pubs[c.domain], want) {
			t.Errorf("pub_%s is not the public half of the file", c.domain)
		}
	}
	if !bytes.Equal(f.secrets[c.domain], f.files[c.domain]) {
		t.Errorf("the backup does not hold kek_%s as it is", c.domain)
	}
	if r, _ := f.Record(c.domain); r.Run != nil {
		t.Errorf("a run is still open: %+v", *r.Run)
	}
}

// A run killed after any one of its changes, then run again, ends as a run that was never killed, with one new key and no more.
// Mutations caught: making a further key on a resume (planRun ignores the record), skipping the recreate after a removal (Removing
// not saved before the file is written), rewrapping before the recreate, or removing before the rewrap.
func TestRekeyKilledAfterEveryChange(t *testing.T) {
	for _, c := range rekeyCases() {
		t.Run(c.name, func(t *testing.T) {
			fresh := func() *fake {
				f := newFake(t)
				if c.seed != nil {
					c.seed(f)
					f.writeNew = true
				}
				return f
			}
			o := c.o
			o.Domain = c.domain
			clean := fresh()
			var said strings.Builder
			o.Out = &said
			out, err, _ := clean.run(o)
			if err != nil || !out.Done() {
				t.Fatalf("a clean run: %v, kept %v\n%s", err, out.Kept, said.String())
			}
			done(t, clean, c)
			clean.noKeys("the output", said.String())
			clean.noKeys("the record", string(clean.record[c.domain]))
			clean.noKeys("the audit notes", strings.Join(clean.notes, "\n"))
			// One row before the key is added and one before the older ones are removed (AUTH 8.4 step 5). Mutation caught: the
			// removal leaving no row of its own.
			note := "key.rotated " + c.domain + " " + list(c.want)
			if got := len(slices.DeleteFunc(slices.Clone(clean.notes), func(s string) bool { return s != note })); got != 2 {
				t.Errorf("notes %v, want two of %q", clean.notes, note)
			}
			t.Logf("changes of a clean run: %v", clean.calls)
			for k := 1; k <= clean.step; k++ {
				f := fresh()
				f.killAt = k
				if _, err, died := f.run(o); !died {
					t.Fatalf("kill %d did not happen: %v", k, err)
				}
				after := f.calls[len(f.calls)-1]
				if k < clean.step {
					f.killAt = 0
					out, err, _ := f.run(o)
					if err != nil || !out.Done() {
						t.Fatalf("after a kill after %q: %v, kept %v\n%s", after, err, out.Kept, said.String())
					}
				}
				t.Logf("killed after change %d, %q", k, after)
				done(t, f, c)
				if t.Failed() {
					t.Fatalf("the state is wrong after a kill after change %d, %q", k, after)
				}
			}
		})
	}
}

// publicOf is the public half the key file of the fake should have.
func (f *fake) publicOf(domain string) []byte {
	f.t.Helper()
	text, _, err := f.KeyFile(domain)
	if err != nil {
		f.t.Fatal(err)
	}
	defer text.Wipe()
	pub, err := keyring.PublicText(domain, text)
	if err != nil {
		f.t.Fatal(err)
	}
	return pub
}

// An older key that values no table counts may use stays for the longest life of its uses, counted from when the next key was
// put in use; the next run after that removes it and makes no key. Mutations caught: a wait counted from nothing (the key removed
// at once), and a second run that rotates again instead of finishing.
func TestRekeyKeepsTheOlderKeyUntilItsUsesEnd(t *testing.T) {
	f := newFake(t)
	o := Options{Domain: keyring.DomainAuthMAC}
	out, err, _ := f.run(o)
	if err != nil || out.Done() || len(out.Kept) != 1 || out.Kept[0].Hold != HeldByTime {
		t.Fatalf("first run: %v, %+v", err, out.Kept)
	}
	want := f.now.Add(keyring.LifeDevice)
	if !out.Kept[0].Until.Equal(want) {
		t.Errorf("kept until %v, want %v", out.Kept[0].Until, want)
	}
	f.now = want.Add(-time.Minute)
	if out, err, _ = f.run(o); err != nil || out.Done() {
		t.Fatalf("a minute before: %v, %+v", err, out.Kept)
	}
	f.now = want
	calls := len(f.calls)
	if out, err, _ = f.run(o); err != nil || !out.Done() {
		t.Fatalf("after the wait: %v, %+v", err, out.Kept)
	}
	if got := f.numbers(o.Domain, f.files[o.Domain]); !slices.Equal(got, []uint16{2}) {
		t.Errorf("the file holds %v, want [2]", got)
	}
	if !slices.Contains(f.calls[calls:], "recreate api") {
		t.Errorf("the api was not recreated after the removal: %v", f.calls[calls:])
	}
}

// No flag removes a key that stored values name. Mutation caught: judge letting --early or --no-backup past the row count.
func TestRekeyNeverRemovesAKeyThatRowsName(t *testing.T) {
	f := newFake(t)
	f.values[keyring.DomainAuthMAC] = []value{{column: claimColumn, n: 1, tenant: "a"}}
	f.values[keyring.DomainDOHToken] = []value{{column: "endpoints.doh_token_ct", n: 1, tenant: "b"}}
	for _, d := range []string{keyring.DomainAuthMAC, keyring.DomainDOHToken} {
		var said strings.Builder
		out, err, _ := f.run(Options{Domain: d, Early: true, NoBackup: true, Out: &said})
		if err != nil || out.Done() || out.Kept[0].Hold != HeldByRows {
			t.Fatalf("%s: %v, %+v", d, err, out.Kept)
		}
		if got := f.numbers(d, f.files[d]); !slices.Equal(got, []uint16{1, 2}) {
			t.Errorf("%s: the file holds %v", d, got)
		}
		if !strings.Contains(said.String(), "key 1 is kept: 1 stored values name it") {
			t.Errorf("%s: the reason is not said:\n%s", d, said.String())
		}
	}
	// Once they are gone the same command finishes, with no third key.
	f.values[keyring.DomainDOHToken] = nil
	out, err, _ := f.run(Options{Domain: keyring.DomainDOHToken})
	if err != nil || !out.Done() || !slices.Equal(f.numbers(keyring.DomainDOHToken, f.files[keyring.DomainDOHToken]), []uint16{2}) {
		t.Fatalf("after the Endpoints rotated: %v, %+v", err, out.Kept)
	}
}

// --new-key makes a further key over one that still waits. Mutation caught: planRun carrying on the old run although asked for
// a new key, so a burnt key could not be replaced while an older one is kept.
func TestRekeyNewKeyRotatesAgain(t *testing.T) {
	f := newFake(t)
	o := Options{Domain: keyring.DomainAuthMAC}
	if _, err, _ := f.run(o); err != nil {
		t.Fatal(err)
	}
	o.NewKey = true
	out, err, _ := f.run(o)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.numbers(o.Domain, f.files[o.Domain]); !slices.Equal(got, []uint16{1, 2, 3}) || len(out.Kept) != 2 {
		t.Errorf("the file holds %v, kept %+v", got, out.Kept)
	}
}

// The older key goes only when a backup holds the new one, or the operator says otherwise (the task of T-566, the order of 10.6).
// Mutations caught: remove ignoring a missing or failed backup; a run closed although the backup failed.
func TestRekeyKeepsTheOlderKeyWithoutABackup(t *testing.T) {
	for name, set := range map[string]func(*fake){
		"no backup is set up": func(f *fake) { f.setUp = false },
		"the backup fails":    func(f *fake) { f.fail["backup"] = errors.New("disk full") },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake(t)
			stored(f, keyring.DomainUserTOTP, "users.totp_secret_ct")
			set(f)
			o := Options{Domain: keyring.DomainUserTOTP}
			out, err, _ := f.run(o)
			if err != nil || out.Done() || !out.NeedBackup {
				t.Fatalf("%v, %+v", err, out)
			}
			if got := f.numbers(o.Domain, f.files[o.Domain]); !slices.Equal(got, []uint16{1, 2}) {
				t.Fatalf("the file holds %v", got)
			}
			for _, v := range f.values[o.Domain] {
				if v.n != 2 {
					t.Errorf("a value was not rewrapped: %d", v.n)
				}
			}
			// With the backup mended the same command removes it.
			f.setUp, f.fail["backup"] = true, nil
			if out, err, _ = f.run(o); err != nil || !out.Done() {
				t.Fatalf("with a backup: %v, %+v", err, out)
			}
			done(t, f, rekeyCase{domain: o.Domain, want: []uint16{2}})
		})
	}
	f := newFake(t)
	f.setUp = false
	out, err, _ := f.run(Options{Domain: keyring.DomainDOHToken, NoBackup: true})
	if err != nil || !out.Done() {
		t.Fatalf("--no-backup: %v, %+v", err, out)
	}
}

// A rewrap that cannot open a value keeps every older key and leaves the run to be carried on. Mutation caught: removing although
// the container command failed.
func TestRekeyStopsWhenTheRewrapFails(t *testing.T) {
	f := newFake(t)
	stored(f, keyring.DomainUserTOTP, "users.totp_secret_ct")
	f.values[keyring.DomainUserTOTP][0].lost = true
	_, err, _ := f.run(Options{Domain: keyring.DomainUserTOTP})
	var refusal *Refusal
	if err == nil || errors.As(err, &refusal) {
		t.Fatalf("want a failure after changes, got %v", err)
	}
	if got := f.numbers(keyring.DomainUserTOTP, f.files[keyring.DomainUserTOTP]); !slices.Equal(got, []uint16{1, 2}) {
		t.Errorf("the file holds %v", got)
	}
	if r, _ := f.Record(keyring.DomainUserTOTP); r.Run == nil || r.Run.To != 2 {
		t.Errorf("the run is not open: %+v", r.Run)
	}
}

// Every wrong state is refused before anything changes: no file written, no container recreated, no note.
func TestRekeyRefusals(t *testing.T) {
	cases := map[string]struct {
		domain string
		set    func(*fake)
		o      Options
		want   string
	}{
		"an unknown domain":    {domain: "nothing", want: "unknown key domain"},
		"the reserved domain":  {domain: keyring.DomainCertWrap, want: "reserved"},
		"no key file":          {set: func(f *fake) { delete(f.files, keyring.DomainAuthMAC) }, want: "cannot be read"},
		"a damaged key file":   {set: func(f *fake) { f.files[keyring.DomainAuthMAC] = []byte("1 x\n") }, want: "not a key file"},
		"the database is down": {set: func(f *fake) { f.fail["rows"] = errors.New("exit 1") }, want: "database cannot be read"},
		"an unreadable record": {set: func(f *fake) { f.fail["record"] = errors.New("bad") }, want: "record"},
		"no kek_root":          {set: func(f *fake) { f.root = nil }, want: "kek_root"},
		"another kek_root":     {set: func(f *fake) { f.root = bytes.Repeat([]byte{1}, 32) }, want: "--new-root"},
		"the admin is down":    {set: func(f *fake) { f.fail["note"] = errors.New("exit 1") }, want: "audit note"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFake(t)
			if c.set != nil {
				c.set(f)
			}
			o := c.o
			o.Domain = c.domain
			if o.Domain == "" {
				o.Domain = keyring.DomainAuthMAC
			}
			before := slices.Clone(f.files[o.Domain])
			var said strings.Builder
			o.Out = &said
			_, err, _ := f.run(o)
			var refusal *Refusal
			if !errors.As(err, &refusal) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%v, want a refusal that says %q", err, c.want)
			}
			if !bytes.Equal(before, f.files[o.Domain]) || slices.ContainsFunc(f.calls, func(s string) bool { return !strings.HasPrefix(s, "record ") }) {
				t.Errorf("something was changed: %v", f.calls)
			}
			f.noKeys("the refusal", err.Error()+said.String())
		})
	}
}

// A new root: --new-root appends its key and keeps the older ones, which no flag would otherwise do.
func TestRekeyOntoANewRoot(t *testing.T) {
	f := newFake(t)
	f.root = bytes.Repeat([]byte{1}, 32)
	if _, err, _ := f.run(Options{Domain: keyring.DomainDOHToken, NewRoot: true}); err != nil {
		t.Fatal(err)
	}
	if got := f.numbers(keyring.DomainDOHToken, f.files[keyring.DomainDOHToken]); !slices.Equal(got, []uint16{2}) {
		t.Errorf("the file holds %v", got)
	}
}

// Declining changes nothing, and the question names what is about to happen. Mutation caught: the record or the key written before
// the answer.
func TestRekeyDeclinedChangesNothing(t *testing.T) {
	f := newFake(t)
	var asked []string
	_, err, _ := f.run(Options{Domain: keyring.DomainAuthMAC, Early: true, Confirm: func(plan []string) (bool, error) {
		asked = plan
		return false, nil
	}})
	if !errors.Is(err, ErrDeclined) || len(f.calls) != 0 {
		t.Fatalf("%v, calls %v", err, f.calls)
	}
	all := strings.Join(asked, "\n")
	for _, want := range []string{"add key 2 to kek_auth_mac", "recreate api", "codes already sent stop matching", "NOW, without waiting", "API token tags"} {
		if !strings.Contains(all, want) {
			t.Errorf("the question does not say %q:\n%s", want, all)
		}
	}
}

// A file put back to an older one (a restore) is rotated from what it holds, and the number made again counts as new. Mutations
// caught: a stale record carried on (no key made), and the old in-use time of the number kept (no recreate, no wait).
func TestRekeyAfterTheFileWasReplaced(t *testing.T) {
	f := newFake(t)
	o := Options{Domain: keyring.DomainAuthMAC, Early: true}
	if _, err, _ := f.run(o); err != nil {
		t.Fatal(err)
	}
	f.setFile(o.Domain, f.derive(o.Domain, 1))
	f.start("api", o.Domain)
	f.now = f.now.Add(1000 * 24 * time.Hour)
	calls := len(f.calls)
	o.Early = false
	out, err, _ := f.run(o)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(f.calls[calls:], "recreate api") {
		t.Errorf("the api was not recreated with the key made again: %v", f.calls[calls:])
	}
	if len(out.Kept) != 1 || !out.Kept[0].Until.Equal(f.now.Add(keyring.LifeDevice)) {
		t.Errorf("the wait did not start again: %+v", out.Kept)
	}
}

// A service that opens what another one seals is recreated first: a sealer that comes up on the new key while the reader is
// still on the old file queues codes that the worker ends for good (AUTH 10). Mutations caught: the two lists in the order of
// the sealer first.
func TestRekeyRecreatesTheReaderFirst(t *testing.T) {
	for domain, sealer := range map[string]string{keyring.DomainSMSCred: "admin", keyring.DomainOTPDelivery: "api"} {
		f := newFake(t)
		if _, err, _ := f.run(Options{Domain: domain, Early: true}); err != nil {
			t.Fatal(err)
		}
		w, s := slices.Index(f.calls, "recreate worker"), slices.Index(f.calls, "recreate "+sealer)
		if w < 0 || s < 0 || w > s {
			t.Errorf("%s: calls %v", domain, f.calls)
		}
	}
}

// --new-root over the root the newest key came from replaces nothing: whoever has that root derives the key made now. It is
// refused before anything changes. Mutation caught: the key derived and the run ending with "done".
func TestRekeyNewRootRefusedOnTheSameRoot(t *testing.T) {
	d := keyring.DomainAdminMAC
	for name, c := range map[string]struct {
		set func(*fake)
		o   Options
	}{
		"one key":                     {o: Options{Domain: d, NewRoot: true}},
		"a further key, over waiting": {set: func(f *fake) { waiting(f, d) }, o: Options{Domain: d, NewRoot: true, NewKey: true, Early: true}},
		"rows under the newest only": {set: func(f *fake) {
			f.values[keyring.DomainDOHToken] = []value{{column: "endpoints.doh_token_ct", n: 1, tenant: "a"}, {column: "endpoints.doh_token_ct", n: 1, tenant: "b"}}
		}, o: Options{Domain: keyring.DomainDOHToken, NewRoot: true}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake(t)
			if c.set != nil {
				c.set(f)
			}
			before := slices.Clone(f.files[c.o.Domain])
			_, err, _ := f.run(c.o)
			var refusal *Refusal
			if !errors.As(err, &refusal) || !strings.Contains(err.Error(), "that same root") || !strings.Contains(err.Error(), "without --new-root") {
				t.Fatalf("%v", err)
			}
			if !bytes.Equal(before, f.files[c.o.Domain]) || len(f.calls) != 0 {
				t.Errorf("something was changed: %v", f.calls)
			}
			f.noKeys("the refusal", err.Error())
		})
	}
}

// Stored values of two tenants name key 2 and the file, made again, holds key 1. Under the old root key 2 derived again opens
// them; under a new root it is another key with the lost one's number, and the loss could no longer be recorded. So a plain
// run asks for a typed line that no --yes answers, and --new-root goes above the number. On a file that the root in place
// made, --new-root asks too: that root may be a leaked one that was copied back. Mutations caught: the number derived with no
// question, the question answered by the plan's yes, --new-root refused on a file the new root made, and --new-root deriving
// from the root of the newest key on `--yes` alone.
func TestRekeyAsksBeforeItDerivesANumberThatRowsName(t *testing.T) {
	d := keyring.DomainDOHToken
	seed := func(root []byte) *fake {
		f := newFake(t)
		f.root = root
		f.setFile(d, f.derive(d, 1))
		f.start("api", d)
		// lost: the file in place does not open them.
		f.values[d] = []value{{column: "endpoints.doh_token_ct", n: 2, tenant: "a", lost: true}, {column: "endpoints.doh_token_ct", n: 2, tenant: "b", lost: true}}
		return f
	}
	remade := bytes.Repeat([]byte{1}, 32)
	yes := func([]string) (bool, error) { return true, nil }
	for name, phrase := range map[string]func(string) (bool, error){
		"nobody to ask": nil,
		"the answer no": func(string) (bool, error) { return false, nil },
	} {
		f := seed(remade)
		if _, err, _ := f.run(Options{Domain: d, Confirm: yes, ConfirmPhrase: phrase}); !errors.Is(err, ErrDeclined) || len(f.calls) != 0 {
			t.Fatalf("%s: %v, calls %v", name, err, f.calls)
		}
	}

	var asked string
	var plan []string
	f := seed(testRoot)
	out, err, _ := f.run(Options{Domain: d, Confirm: func(p []string) (bool, error) { plan = p; return true, nil },
		ConfirmPhrase: func(p string) (bool, error) { asked = p; return true, nil }})
	if err != nil || !out.Done() || !slices.Equal(f.numbers(d, f.files[d]), []uint16{2}) {
		t.Fatalf("the original root: %v, %+v, %v", err, out.Kept, f.numbers(d, f.files[d]))
	}
	if asked != "derive key 2 of doh_token" || !strings.Contains(strings.Join(plan, "\n"), "keys declare-lost doh_token --key-number 2") {
		t.Errorf("asked %q, plan:\n%s", asked, strings.Join(plan, "\n"))
	}

	for name, phrase := range map[string]func(string) (bool, error){
		"nobody to ask": nil,
		"the answer no": func(string) (bool, error) { return false, nil },
	} {
		f := seed(remade)
		if _, err, _ := f.run(Options{Domain: d, NewRoot: true, Confirm: yes, ConfirmPhrase: phrase}); !errors.Is(err, ErrDeclined) || len(f.calls) != 0 {
			t.Fatalf("--new-root from the same root, %s: %v, calls %v", name, err, f.calls)
		}
	}

	f = seed(remade)
	asked = ""
	out, err, _ = f.run(Options{Domain: d, NewRoot: true, ConfirmPhrase: func(p string) (bool, error) { asked = p; return true, nil }})
	if err != nil || !out.Done() || asked != "derive key 3 of doh_token from the same root" || !slices.Equal(f.numbers(d, f.files[d]), []uint16{3}) {
		t.Fatalf("--new-root: %v, %+v, asked %q, %v", err, out.Kept, asked, f.numbers(d, f.files[d]))
	}
	if _, err := lose(t, f, d, 2); err != nil {
		t.Errorf("the lost number cannot be declared lost: %v", err)
	}
}

// The times of the record hold only for the key file they were noted for. A file put back, run on and changed again had the
// containers on the older key since, so nothing is removed at once. Mutation caught: the times believed by number alone.
func TestRekeyDistrustsTimesOfAnotherFile(t *testing.T) {
	old := map[uint16]time.Time{2: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)}
	t.Run("a line put back by hand", func(t *testing.T) {
		d := keyring.DomainInviteSign
		f := newFake(t)
		f.setFile(d, f.derive(d, 1, 2))
		noted(f, d, Record{InUse: old})
		f.setFile(d, f.derive(d, 1))
		f.start("api", d)
		f.start("admin", d)
		f.setFile(d, f.derive(d, 1, 2))
		if r, text := report(f); !strings.Contains(domainOf(t, r, d).Next, "to have started the services on key 2") {
			t.Errorf("status believes the old time:\n%s", text)
		}
		out, err, _ := f.run(Options{Domain: d})
		if err != nil || len(out.Kept) != 1 || !out.Kept[0].Until.Equal(f.now.Add(keyring.LifeInvite)) {
			t.Fatalf("%v, %+v", err, out.Kept)
		}
		if !slices.Contains(f.calls, "recreate api") || !slices.Contains(f.calls, "recreate admin") {
			t.Errorf("the services were not started on the file: %v", f.calls)
		}
	})
	t.Run("a number that rows name and the file lost", func(t *testing.T) {
		d := keyring.DomainAuthMAC
		f := newFake(t)
		f.setFile(d, f.derive(d, 1, 2))
		noted(f, d, Record{InUse: old})
		f.setFile(d, f.derive(d, 1))
		f.start("api", d)
		f.values[d] = []value{{column: claimColumn, n: 2, tenant: "a", lost: true}, {column: claimColumn, n: 2, tenant: "b", lost: true}}
		f.root = bytes.Repeat([]byte{1}, 32)
		out, err, _ := f.run(Options{Domain: d, NewRoot: true})
		if err != nil || len(out.Kept) != 1 || out.Kept[0].N != 1 || !out.Kept[0].Until.Equal(f.now.Add(keyring.LifeDevice)) {
			t.Fatalf("%v, %+v, %v", err, out.Kept, f.numbers(d, f.files[d]))
		}
	})
}

// The services that the profile recreates for each domain run in the order api before admin for invite_sign (AUTH 8.4).
func TestInviteSignRecreatesTheAPIFirst(t *testing.T) {
	f := newFake(t)
	if _, err, _ := f.run(Options{Domain: keyring.DomainInviteSign}); err != nil {
		t.Fatal(err)
	}
	a, b := slices.Index(f.calls, "recreate api"), slices.Index(f.calls, "recreate admin")
	if a < 0 || b < 0 || a > b {
		t.Errorf("calls %v", f.calls)
	}
	if p := slices.Index(f.calls, "public invite_sign"); p < 0 || p > a {
		t.Errorf("the api was recreated before the public half was written: %v", f.calls)
	}
}

var _ World = (*fake)(nil)

// A file that already holds an older line (rotated by hand with `keys derive --rotate`, or a record that was lost) is finished, not
// rotated once more. Mutation caught: planRun making a new key over one that was never put in use by this command.
func TestRekeyCarriesOnAFileRotatedByHand(t *testing.T) {
	f := newFake(t)
	stored(f, keyring.DomainUserTOTP, "users.totp_secret_ct")
	f.setFile(keyring.DomainUserTOTP, f.derive(keyring.DomainUserTOTP, 1, 2))
	out, err, _ := f.run(Options{Domain: keyring.DomainUserTOTP})
	if err != nil || !out.Done() {
		t.Fatalf("%v, %+v", err, out.Kept)
	}
	done(t, f, rekeyCase{domain: keyring.DomainUserTOTP, want: []uint16{2}})
}

// A line of the count that does not read stops the command: a count that was dropped would let a key that values name be removed.
// Mutation caught: an unknown line skipped.
func TestParseCountsRefusesWhatItCannotRead(t *testing.T) {
	rows, err := ParseCounts("kn|user_totp|users.totp_secret_ct|7|2\n\ncl|3|1\n")
	if err != nil || rows.Under(keyring.DomainUserTOTP, 7) != 2 || rows.Under(keyring.DomainAuthMAC, 3) != 1 {
		t.Fatalf("%v, %+v", err, rows)
	}
	for _, bad := range []string{"ERROR: x", "kn|user_totp|users.totp_secret_ct|7", "kn|nothing|a.b|1|1", "kn|user_totp|a.b|70000|1",
		"kn|user_totp|a.b|1|-1", "cl|x|1"} {
		if _, err := ParseCounts(bad); err == nil {
			t.Errorf("%q was read", bad)
		}
	}
}

// waiting is admin_mac or auth_mac a week after a routine rotation: two lines, the newer one in use, the older one waiting.
func waiting(f *fake, domain string) {
	f.setFile(domain, f.derive(domain, 1, 2))
	for _, s := range []string{"api", "admin"} {
		if f.loaded[s][domain] != nil {
			f.start(s, domain)
		}
	}
	noted(f, domain, Record{InUse: map[uint16]time.Time{2: time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC)}, Run: &Run{To: 2, Ended: true}})
}

// What a run that ends with 13 tells the operator to type has the options of that run: without --early or --end-claim-links
// the next one keeps the leaked key, and with --new-key it makes one more. Mutations caught: the flags left out of the printed
// command, --new-key or --new-root printed in it, and the numbers that are free to go not named.
func TestRekeyAdviceKeepsTheOptionsOfTheRun(t *testing.T) {
	d := keyring.DomainAuthMAC
	f := newFake(t)
	f.values[d] = []value{{column: claimColumn, n: 1, tenant: "a"}, {column: claimColumn, n: 1, tenant: "b"}}
	f.linksMayEnd = true
	f.fail["backup"] = errors.New("disk full")
	yes := func(string) (bool, error) { return true, nil }
	var said strings.Builder
	out, err, _ := f.run(Options{Domain: d, NewKey: true, Early: true, EndClaimLinks: true, ConfirmPhrase: yes, Out: &said})
	if err != nil || !out.NeedBackup {
		t.Fatalf("%v, %+v\n%s", err, out, said.String())
	}
	for _, want := range []string{"key 1 is free to go", "run `sudo ctrlz rekey auth_mac --early --end-claim-links` again", "`sudo ctrlz rekey auth_mac --early --end-claim-links --no-backup`"} {
		if !strings.Contains(said.String(), want) {
			t.Errorf("the run does not say %q:\n%s", want, said.String())
		}
	}
	f.fail["backup"] = nil
	if out, err, _ = f.run(Options{Domain: d, Early: true, EndClaimLinks: true, ConfirmPhrase: yes}); err != nil || !out.Done() {
		t.Fatalf("the printed command: %v, %+v", err, out)
	}
	if got := f.numbers(d, f.files[d]); !slices.Equal(got, []uint16{2}) {
		t.Errorf("the file holds %v, want [2]", got)
	}

	// Values hold the older key: the command to run once they are gone keeps --early and --no-backup.
	d = keyring.DomainDOHToken
	f = newFake(t)
	stored(f, d, "endpoints.doh_token_ct")
	said.Reset()
	if _, err, _ := f.run(Options{Domain: d, Early: true, NoBackup: true, Out: &said}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(said.String(), "then run `sudo ctrlz rekey doh_token --early --no-backup` again") {
		t.Errorf("the options are dropped:\n%s", said.String())
	}
}

// --early over a key that waits makes no new key, and says so before and after: an operator who came to replace a leaked key
// must not read "done" as that. --new-key --early replaces it. Mutations caught: the line dropped from the plan or from the
// end, and --new-key carrying on the waiting run.
func TestRekeyEarlyOverAWaitingKeySaysItMakesNoKey(t *testing.T) {
	d := keyring.DomainAdminMAC
	f := newFake(t)
	waiting(f, d)
	var said strings.Builder
	var plan []string
	out, err, _ := f.run(Options{Domain: d, Early: true, Out: &said, Confirm: func(p []string) (bool, error) { plan = p; return true, nil }})
	if err != nil || !out.Done() || !slices.Equal(f.numbers(d, f.files[d]), []uint16{2}) {
		t.Fatalf("%v, %+v, %v", err, out.Kept, f.numbers(d, f.files[d]))
	}
	for where, text := range map[string]string{"the plan": strings.Join(plan, "\n"), "the output": said.String()} {
		if !strings.Contains(text, "no new key is made: key 2 stays the encrypting key") || !strings.Contains(text, "rekey admin_mac --new-key --early") {
			t.Errorf("%s does not say that no key is made:\n%s", where, text)
		}
	}
	f = newFake(t)
	waiting(f, d)
	said.Reset()
	out, err, _ = f.run(Options{Domain: d, NewKey: true, Early: true, Out: &said})
	if err != nil || !out.Done() || !slices.Equal(f.numbers(d, f.files[d]), []uint16{3}) {
		t.Fatalf("--new-key --early: %v, %+v, %v", err, out.Kept, f.numbers(d, f.files[d]))
	}
	if strings.Contains(said.String(), "no new key is made") {
		t.Errorf("a run that made a key says it made none:\n%s", said.String())
	}
}

// --new-root over a file that holds an older line still ends with a key of the root in place: without it the newest key stays on
// the lost root. Running it again makes no second one. Mutation caught: the older line carried on and the flag ignored.
func TestRekeyNewRootOverAnOlderLine(t *testing.T) {
	d := keyring.DomainAuthMAC
	f := newFake(t)
	f.setFile(d, f.derive(d, 1, 2))
	f.values[d] = []value{{column: claimColumn, n: 1, tenant: "a"}, {column: claimColumn, n: 1, tenant: "b"}}
	f.root = bytes.Repeat([]byte{1}, 32)
	fromNewRoot := func() {
		t.Helper()
		root, text := secret.NewBytes(f.root), secret.NewBytes(f.files[d])
		defer root.Wipe()
		defer text.Wipe()
		prov, err := keyring.Identify(root, d, text)
		if err != nil || !prov.NewestFromRoot() || prov.Newest() != 3 {
			t.Fatalf("%v: the newest key is %d, from the new root: %v", err, prov.Newest(), prov.NewestFromRoot())
		}
	}
	var plan []string
	if _, err, _ := f.run(Options{Domain: d, NewRoot: true, Confirm: func(p []string) (bool, error) { plan = p; return true, nil }}); err != nil {
		t.Fatal(err)
	}
	fromNewRoot()
	if !strings.Contains(strings.Join(plan, "\n"), "NOT the one") {
		t.Errorf("the question does not say that the root is another:\n%s", strings.Join(plan, "\n"))
	}
	if _, err, _ := f.run(Options{Domain: d, NewRoot: true}); err != nil {
		t.Fatal(err)
	}
	fromNewRoot()
}

// A key of a new root never takes a number that stored values name: it would pass for the lost one, and declare-lost would refuse
// it as present. Mutation caught: the number after the newest of the file.
func TestRekeyNewRootGoesAboveWhatRowsName(t *testing.T) {
	d := keyring.DomainDOHToken
	f := newFake(t)
	f.values[d] = []value{{column: "endpoints.doh_token_ct", n: 2, tenant: "a", lost: true}, {column: "endpoints.doh_token_ct", n: 2, tenant: "b", lost: true}}
	f.root = bytes.Repeat([]byte{1}, 32)
	out, err, _ := f.run(Options{Domain: d, NewRoot: true})
	if err != nil || !out.Done() {
		t.Fatalf("%v, %+v", err, out.Kept)
	}
	if got := f.numbers(d, f.files[d]); !slices.Equal(got, []uint16{3}) {
		t.Fatalf("the file holds %v, want [3]", got)
	}
	if _, err := lose(t, f, d, 2); err != nil {
		t.Errorf("the lost number cannot be declared lost: %v", err)
	}
}

// A --new-root run that was refused leaves nothing behind: the next plain run proves the root again. Mutation caught: the flag,
// or the run itself, kept in the record when the audit note failed.
func TestRekeyRefusedNewRootIsForgotten(t *testing.T) {
	d := keyring.DomainAuthMAC
	f := newFake(t)
	f.root = bytes.Repeat([]byte{1}, 32)
	f.fail["note"] = errors.New("exit 1")
	var refusal *Refusal
	if _, err, _ := f.run(Options{Domain: d, NewRoot: true}); !errors.As(err, &refusal) {
		t.Fatalf("%v", err)
	}
	if r, _ := f.Record(d); r.Run != nil {
		t.Fatalf("a refused run is open: %+v", *r.Run)
	}
	f.fail["note"] = nil
	if _, err, _ := f.run(Options{Domain: d}); !errors.As(err, &refusal) || !strings.Contains(err.Error(), "--new-root") {
		t.Fatalf("a plain run after it: %v", err)
	}
	if got := f.numbers(d, f.files[d]); !slices.Equal(got, []uint16{1}) {
		t.Errorf("the file holds %v", got)
	}
}

// A leaked auth_mac line that claim links of two tenants name is removed on the typed phrase and on nothing else; a link alone
// must not keep the line for as long as its owner likes. Mutations caught: judge ignoring the flag, the phrase not asked or any
// answer taken, and the question asked while the line may not go anyway.
func TestRekeyEndsClaimLinksOnTheTypedPhrase(t *testing.T) {
	d := keyring.DomainAuthMAC
	seed := func() *fake {
		f := newFake(t)
		f.values[d] = []value{{column: claimColumn, n: 1, tenant: "a"}, {column: claimColumn, n: 1, tenant: "b"}}
		return f
	}
	var asked string
	answer := func(yes bool) func(string) (bool, error) {
		return func(phrase string) (bool, error) { asked = phrase; return yes, nil }
	}

	for name, confirm := range map[string]func(string) (bool, error){"nobody to ask": nil, "the answer no": answer(false)} {
		f := seed()
		before := len(f.calls)
		if _, err, _ := f.run(Options{Domain: d, Early: true, EndClaimLinks: true, ConfirmPhrase: confirm}); !errors.Is(err, ErrDeclined) || len(f.calls) != before {
			t.Fatalf("%s: %v, calls %v", name, err, f.calls)
		}
	}

	// Inside the wait nothing is asked and nothing ends.
	f := seed()
	asked = ""
	var said strings.Builder
	out, err, _ := f.run(Options{Domain: d, EndClaimLinks: true, ConfirmPhrase: answer(true), Out: &said})
	if err != nil || out.Done() || asked != "" || !slices.Equal(f.numbers(d, f.files[d]), []uint16{1, 2}) {
		t.Fatalf("inside the wait: %v, asked %q, %+v", err, asked, out.Kept)
	}

	f = seed()
	f.linksMayEnd = true
	said.Reset()
	var plan []string
	out, err, _ = f.run(Options{Domain: d, NewKey: true, Early: true, EndClaimLinks: true, ConfirmPhrase: answer(true), Out: &said,
		Confirm: func(p []string) (bool, error) { plan = p; return true, nil }})
	if err != nil || !out.Done() {
		t.Fatalf("%v, %+v\n%s", err, out.Kept, said.String())
	}
	if asked != "end claim links 2" {
		t.Errorf("asked %q", asked)
	}
	if got := f.numbers(d, f.files[d]); !slices.Equal(got, []uint16{2}) || !bytes.Equal(f.loaded["api"][d], f.files[d]) {
		t.Errorf("the file holds %v", got)
	}
	if !strings.Contains(strings.Join(plan, "\n"), "END the claim links of 2 Endpoints") || !strings.Contains(said.String(), "answer 404") {
		t.Errorf("the links that end are not said:\n%s\n%s", strings.Join(plan, "\n"), said.String())
	}

	var refusal *Refusal
	if _, err, _ := seed().run(Options{Domain: keyring.DomainDOHToken, EndClaimLinks: true, ConfirmPhrase: answer(true)}); !errors.As(err, &refusal) {
		t.Errorf("--end-claim-links over doh_token: %v", err)
	}
}

// The removal has its own audit row, and without it no key is removed; after other changes that is no refusal. Mutation caught:
// one flag for both rows, so that a run which added a key removed the older ones without a row.
func TestRekeyRemovalNeedsItsOwnNote(t *testing.T) {
	d := keyring.DomainUserTOTP
	f := newFake(t)
	stored(f, d, "users.totp_secret_ct")
	// The note fails from the rewrap on: the one before the key has been written by then.
	w := &noteFailsAfterRewrap{fake: f}
	f.noted = false
	_, err := Rekey(context.Background(), w, Options{Domain: d})
	var refusal *Refusal
	if err == nil || errors.As(err, &refusal) || !strings.Contains(err.Error(), "no key was removed") {
		t.Fatalf("%v", err)
	}
	if got := f.numbers(d, f.files[d]); !slices.Equal(got, []uint16{1, 2}) {
		t.Errorf("the file holds %v", got)
	}
}

type noteFailsAfterRewrap struct {
	*fake
	rewrapped bool
}

func (w *noteFailsAfterRewrap) Rewrap(ctx context.Context, domain string, how Rewrap) error {
	w.rewrapped = true
	return w.fake.Rewrap(ctx, domain, how)
}

func (w *noteFailsAfterRewrap) Note(ctx context.Context, event, domain string, n uint16) error {
	if w.rewrapped {
		return errors.New("exit 1")
	}
	return w.fake.Note(ctx, event, domain, n)
}

// An older release is refused before anything, and leftovers of an interrupted key write are removed and said. Mutations caught:
// the probe after the first write, and the leftovers left for every later backup.
func TestRekeyProbesAndCleans(t *testing.T) {
	d := keyring.DomainAuthMAC
	f := newFake(t)
	f.fail["probe"] = errors.New("exit 2")
	var refusal *Refusal
	if _, err, _ := f.run(Options{Domain: d}); !errors.As(err, &refusal) || !strings.Contains(err.Error(), "older release") || len(f.calls) != 0 {
		t.Fatalf("%v, calls %v", err, f.calls)
	}
	f.fail["probe"], f.temps = nil, 2
	var said strings.Builder
	if _, err, _ := f.run(Options{Domain: d, Out: &said}); err != nil || f.temps != 0 || !strings.Contains(said.String(), "removed 2 file(s)") {
		t.Fatalf("%v, %d left: %q", err, f.temps, said.String())
	}
}
