package keyops

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
)

func report(f *fake) (Report, string) {
	r := Inspect(context.Background(), f)
	var b strings.Builder
	r.Write(&b)
	return r, b.String()
}

// noted puts a record of the domain in place, for the key file as it is now.
func noted(f *fake, domain string, r Record) {
	f.t.Helper()
	r.File = f.written[domain]
	b, err := json.Marshal(r)
	if err != nil {
		f.t.Fatal(err)
	}
	f.record[domain] = b
}

// inUse is a record of a rotation that ended: key n was put in use a day before the fake's clock.
func inUse(f *fake, domain string, n uint16) {
	noted(f, domain, Record{InUse: map[uint16]time.Time{n: f.now.Add(-24 * time.Hour)}, Run: &Run{To: n, Ended: true}})
}

func domainOf(t *testing.T, r Report, name string) Domain {
	t.Helper()
	i := slices.IndexFunc(r.Domains, func(d Domain) bool { return d.Name == name })
	if i < 0 {
		t.Fatalf("no domain %s in the report", name)
	}
	return r.Domains[i]
}

// A fresh server has nothing to do, every domain of the key ring is listed, and the report holds no key.
func TestStatusOfAFreshServer(t *testing.T) {
	f := newFake(t)
	r, text := report(f)
	if r.Class() != ClassOK {
		t.Fatalf("class %d\n%s", r.Class(), text)
	}
	for _, d := range keyring.Domains() {
		if domainOf(t, r, d).Name != d || !strings.Contains(text, "\n"+d+"\n") && !strings.HasPrefix(text, d+"\n") {
			t.Errorf("%s is not in the report:\n%s", d, text)
		}
	}
	if len(f.calls) != 0 {
		t.Errorf("status changed the host: %v", f.calls)
	}
	f.noKeys("the report", text)
}

// Each state of a domain has its class and one next step. Mutations caught: a missing key read as pending, the rewrap not said,
// the date of the wait left out.
func TestStatusStates(t *testing.T) {
	cases := map[string]struct {
		domain string
		set    func(*fake)
		class  Class
		want   []string
		next   string
	}{
		"waiting for a rewrap": {domain: keyring.DomainUserTOTP, set: func(f *fake) {
			stored(f, keyring.DomainUserTOTP, "users.totp_secret_ct")
			f.setFile(keyring.DomainUserTOTP, f.derive(keyring.DomainUserTOTP, 1, 2))
			inUse(f, keyring.DomainUserTOTP, 2)
		}, class: ClassPending, want: []string{"3 stored values name it (users.totp_secret_ct 3)", "waits for a rewrap"}, next: "`sudo ctrlz rekey user_totp` (re-encrypts"},
		"an older key free to go": {domain: keyring.DomainAdminTOTP, set: func(f *fake) {
			f.setFile(keyring.DomainAdminTOTP, f.derive(keyring.DomainAdminTOTP, 1, 2))
			inUse(f, keyring.DomainAdminTOTP, 2)
		}, class: ClassPending, want: []string{"free to be removed"}, next: "(removes key 1)"},
		"an older key waiting": {domain: keyring.DomainAdminMAC, set: func(f *fake) {
			f.setFile(keyring.DomainAdminMAC, f.derive(keyring.DomainAdminMAC, 1, 2))
			noted(f, keyring.DomainAdminMAC, Record{InUse: map[uint16]time.Time{2: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)}, Run: &Run{To: 2, Ended: true}})
		}, class: ClassPending, want: []string{"values no table counts may use it until 2027-01-30", "in use since 2026-11-01 (30 days)"},
			next: "`sudo ctrlz rekey admin_mac` on or after 2027-01-30 00:00 UTC"},
		// A file rotated by hand, or one whose record was lost or belongs to another copy of it: the services may run on the
		// older key, so no advice may send the owners to change anything first. Mutation caught: "New link" over such a file.
		"claim links and no rekey that started the newest key": {domain: keyring.DomainAuthMAC, set: func(f *fake) {
			f.setFile(keyring.DomainAuthMAC, f.derive(keyring.DomainAuthMAC, 1, 2))
			f.values[keyring.DomainAuthMAC] = []value{{column: claimColumn, n: 1, tenant: "a"}}
		}, class: ClassPending, want: []string{"age not recorded", "may not have it yet"},
			next: "to have started the services on key 2"},
		"rows name a key that is gone": {domain: keyring.DomainUserTOTP, set: func(f *fake) {
			f.values[keyring.DomainUserTOTP] = []value{{column: "users.totp_secret_ct", n: 3, tenant: "a"}, {column: "users.totp_secret_ct", n: 3, tenant: "b"}}
		}, class: ClassMissing, want: []string{"key 3: MISSING from the key file", "2 stored values name it"}, next: "declare-lost user_totp --key-number 3"},
		"an admin's key that is gone": {domain: keyring.DomainAdminTOTP, set: func(f *fake) {
			f.values[keyring.DomainAdminTOTP] = []value{{column: "admin_users.totp_secret_ct", n: 3}}
		}, class: ClassMissing, next: "reset-totp --user NAME"},
		"a missing key file": {domain: keyring.DomainSMSCred, set: func(f *fake) { delete(f.files, keyring.DomainSMSCred) },
			class: ClassMissing, want: []string{"the key file is MISSING"}, next: "gen-secrets"},
		"a damaged key file": {domain: keyring.DomainSMSCred, set: func(f *fake) { f.files[keyring.DomainSMSCred] = []byte("x\n") },
			class: ClassMissing, want: []string{"cannot be read"}, next: "repair"},
		"a declare-lost that stopped": {domain: keyring.DomainUserTOTP, set: func(f *fake) {
			f.values[keyring.DomainUserTOTP] = []value{{column: "users.totp_secret_ct", n: 1, tenant: "b", lost: true}}
			f.record[keyring.DomainUserTOTP] = []byte(`{"lost":1}`)
		}, class: ClassPending, next: "a declare-lost stopped half way: `sudo ctrlz keys declare-lost user_totp --key-number 1`"},
		// The state after a total loss: the files made again start at 1, the number the unreadable values name. Mutation caught:
		// status judging by the number alone, which answered "nothing to do".
		"a key made again that opens nothing": {domain: keyring.DomainUserTOTP, set: lost,
			class: ClassMissing, want: []string{"2 of them do NOT open"}, next: "declare-lost user_totp --key-number 1`"},
		"sms credentials the key in place does not open": {domain: keyring.DomainSMSCred, set: func(f *fake) {
			f.values[keyring.DomainSMSCred] = []value{{column: "sms_gateways.credentials_ct", n: 1, tenant: "a", lost: true}}
		}, class: ClassMissing, want: []string{"1 of them do NOT open"}, next: "enter the credentials on the SMS page again"},
		"an admin seed the key in place does not open": {domain: keyring.DomainAdminTOTP, set: func(f *fake) {
			f.values[keyring.DomainAdminTOTP] = []value{{column: "admin_users.totp_secret_ct", n: 1, lost: true}}
		}, class: ClassMissing, next: "reset-totp --user NAME"},
		// Nothing can open these: the report must not read as a proof. Mutation caught: "nothing to do" over unchecked values.
		"values nothing can check": {domain: keyring.DomainDOHToken, set: func(f *fake) {
			stored(f, keyring.DomainDOHToken, "endpoints.doh_token_ct")
		}, class: ClassOK, want: []string{"not checked whether these open: endpoints.doh_token_ct"}, next: "cannot tell whether every stored value"},
		"seeds that all open": {domain: keyring.DomainUserTOTP, set: func(f *fake) {
			stored(f, keyring.DomainUserTOTP, "users.totp_secret_ct")
		}, class: ClassOK, want: []string{"all open"}},
		// A line that rekey --end-claim-links removed is no lost key. Mutation caught: exit 14 until every owner made a New link.
		"claim links of a removed line": {domain: keyring.DomainAuthMAC, set: func(f *fake) {
			f.setFile(keyring.DomainAuthMAC, f.derive(keyring.DomainAuthMAC, 2))
			f.values[keyring.DomainAuthMAC] = []value{{column: claimColumn, n: 1, tenant: "a"}, {column: claimColumn, n: 1, tenant: "b"}}
		}, class: ClassOK, want: []string{"removed from the key file", "answer 404"}},
		"a mark whose run had finished": {domain: keyring.DomainUserTOTP, set: func(f *fake) {
			f.record[keyring.DomainUserTOTP] = []byte(`{"lost":1}`)
		}, class: ClassOK},
		"claim links holding a key": {domain: keyring.DomainAuthMAC, set: func(f *fake) {
			f.setFile(keyring.DomainAuthMAC, f.derive(keyring.DomainAuthMAC, 1, 2))
			f.values[keyring.DomainAuthMAC] = []value{{column: claimColumn, n: 1, tenant: "a"}}
			inUse(f, keyring.DomainAuthMAC, 2)
		}, class: ClassPending, want: []string{claimColumn + " 1", "key 2: encrypts new values"}, next: "New link"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFake(t)
			c.set(f)
			r, text := report(f)
			d := domainOf(t, r, c.domain)
			if d.Class != c.class || r.Class() != c.class {
				t.Errorf("class %d of the domain and %d of the report, want %d\n%s", d.Class, r.Class(), c.class, text)
			}
			if !strings.Contains(d.Next, c.next) {
				t.Errorf("next is %q, want %q", d.Next, c.next)
			}
			for _, want := range c.want {
				if !strings.Contains(text, want) {
					t.Errorf("the report does not say %q:\n%s", want, text)
				}
			}
			f.noKeys("the report", text)
		})
	}
}

// With no database the files are still reported and the report says it does not know what names each key.
func TestStatusWithoutTheDatabase(t *testing.T) {
	f := newFake(t)
	f.fail["rows"] = errors.New("exit 1")
	r, text := report(f)
	if r.Class() != ClassUnknown || !strings.Contains(text, "the database could not be read") || !strings.Contains(text, "key 1: encrypts new values") {
		t.Errorf("class %d:\n%s", r.Class(), text)
	}
	if strings.Contains(text, "no stored value names it") {
		t.Errorf("an unknown count is printed as none:\n%s", text)
	}
	// What the files alone show is still the worse answer. Mutation caught: the database hiding a key file that is gone.
	delete(f.files, keyring.DomainSMSCred)
	if r, text = report(f); r.Class() != ClassMissing {
		t.Errorf("class %d with a key file gone, want %d:\n%s", r.Class(), ClassMissing, text)
	}
}

// A rotation that stopped before the services were started again leaves them on the older key: status says to run the same
// command, and neither calls the new key the one in use nor sends owners to rotate theirs. Mutations caught: the open run
// read only for a file with one line.
func TestStatusOfARunThatStoppedBeforeTheRecreate(t *testing.T) {
	for domain, column := range map[string]string{
		keyring.DomainAuthMAC: claimColumn, keyring.DomainDOHToken: "endpoints.doh_token_ct", keyring.DomainOTPDelivery: "otp_challenges.delivery_ct",
	} {
		t.Run(domain, func(t *testing.T) {
			f := newFake(t)
			f.values[domain] = []value{{column: column, n: 1, tenant: "a"}, {column: column, n: 1, tenant: "b"}}
			f.fail["recreate"] = errors.New("exit 1")
			if _, err, _ := f.run(Options{Domain: domain}); err == nil {
				t.Fatal("a failed recreate passed")
			}
			r, text := report(f)
			d := domainOf(t, r, domain)
			if d.Class != ClassPending || !strings.Contains(d.Next, "stopped before its end") || !strings.Contains(d.Next, "`sudo ctrlz rekey "+domain+"` again") {
				t.Errorf("class %d, next %q", d.Class, d.Next)
			}
			if strings.Contains(text, "key 2: encrypts new values") || !strings.Contains(text, "may not have it yet") {
				t.Errorf("a key no service was started on is reported in use:\n%s", text)
			}
		})
	}
}

// A removal that stopped before the services were started again leaves them accepting the key that left the file, also when
// another older line is still held.
func TestStatusOfARemovalThatStopped(t *testing.T) {
	d := keyring.DomainAuthMAC
	seed := func() *fake {
		f := newFake(t)
		f.setFile(d, f.derive(d, 1, 2))
		f.start("api", d)
		f.values[d] = []value{{column: claimColumn, n: 2, tenant: "a"}, {column: claimColumn, n: 2, tenant: "b"}}
		return f
	}
	o := Options{Domain: d, NewKey: true, Early: true}
	clean := seed()
	if _, err, _ := clean.run(o); err != nil {
		t.Fatal(err)
	}
	var writes []int
	for i, c := range clean.calls {
		if c == "write "+d {
			writes = append(writes, i+1)
		}
	}
	if len(writes) != 2 {
		t.Fatalf("calls %v, want the new key and the removal", clean.calls)
	}
	f := seed()
	f.killAt = writes[1]
	if _, err, died := f.run(o); !died {
		t.Fatalf("the run did not die: %v", err)
	}
	if got := f.numbers(d, f.files[d]); !slices.Equal(got, []uint16{2, 3}) {
		t.Fatalf("the file holds %v", got)
	}
	r, text := report(f)
	if next := domainOf(t, r, d).Next; !strings.Contains(next, "may still accept key 1") || !strings.Contains(next, "again") {
		t.Errorf("next %q\n%s", next, text)
	}
}

// The age of the newest key is the recorded time it was put in use, and only without one the time the file was written.
func TestStatusAges(t *testing.T) {
	f := newFake(t)
	_, text := report(f)
	if !strings.Contains(text, "age not recorded; the key file was written 2 days ago") {
		t.Errorf("no age from the file:\n%s", text)
	}
	if _, err, _ := f.run(Options{Domain: keyring.DomainDOHToken}); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(10 * 24 * time.Hour)
	if _, text = report(f); !strings.Contains(text, "key 2: encrypts new values; in use since 2026-12-01 (10 days)") {
		t.Errorf("no age from the record:\n%s", text)
	}
}

func lose(t *testing.T, f *fake, domain string, n uint16) (Loss, error) {
	t.Helper()
	return PlanLoss(context.Background(), f, domain, n)
}

// A key that is there and works is not given up, and a number nothing names is not either. Mutations caught: each refusal of
// PlanLoss removed.
func TestDeclareLostRefusals(t *testing.T) {
	cases := map[string]struct {
		domain string
		n      uint16
		set    func(*fake)
		want   string
	}{
		"an unknown domain":     {domain: "x", n: 1, want: "unknown key domain"},
		"the reserved domain":   {domain: keyring.DomainCertWrap, n: 1, want: "reserved"},
		"number 0":              {domain: keyring.DomainAuthMAC, n: 0, want: "start at 1"},
		"a MAC key in the file": {domain: keyring.DomainAuthMAC, n: 1, want: "it is not lost"},
		"a DoH key in the file": {domain: keyring.DomainDOHToken, n: 1, want: "it is not lost"},
		"a number never held":   {domain: keyring.DomainAdminMAC, n: 9, want: "never held"},
		"a number a rotation removed": {domain: keyring.DomainAdminMAC, n: 1, want: "removed by a rotation",
			set: func(f *fake) { f.setFile(keyring.DomainAdminMAC, f.derive(keyring.DomainAdminMAC, 2)) }},
		"a DoH key nothing names":   {domain: keyring.DomainDOHToken, n: 9, want: "nothing to give up"},
		"a seed key that is unused": {domain: keyring.DomainUserTOTP, n: 1, want: "nothing is lost"},
		"a seed key never used":     {domain: keyring.DomainUserTOTP, n: 7, want: "nothing to give up"},
		"an admin's authenticator":  {domain: keyring.DomainAdminTOTP, n: 1, want: "reset-totp"},
		"no key file to prove with": {domain: keyring.DomainSMSCred, n: 1, want: "put kek_sms_cred back",
			set: func(f *fake) { delete(f.files, keyring.DomainSMSCred) }},
		"a damaged key file": {domain: keyring.DomainAuthMAC, n: 3, want: "repair", set: func(f *fake) { f.files[keyring.DomainAuthMAC] = []byte("x\n") }},
		"the database down":  {domain: keyring.DomainUserTOTP, n: 1, want: "database cannot be read", set: func(f *fake) { f.fail["rows"] = errors.New("x") }},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFake(t)
			if c.set != nil {
				c.set(f)
			}
			_, err := lose(t, f, c.domain, c.n)
			var refusal *Refusal
			if !errors.As(err, &refusal) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%v, want a refusal that says %q", err, c.want)
			}
			if len(f.calls) != 0 {
				t.Errorf("something was changed: %v", f.calls)
			}
		})
	}
}

// lost is a total loss of user_totp: the key is made again as number 1, the old seeds of two tenants name 1 and do not open, and
// one seed enrolled since does.
func lost(f *fake) {
	f.values[keyring.DomainUserTOTP] = []value{
		{column: "users.totp_secret_ct", n: 1, tenant: "a", lost: true},
		{column: "users.totp_secret_ct", n: 1, tenant: "b", lost: true},
		{column: "users.totp_secret_ct", n: 1, tenant: "b"},
	}
}

// The declaration names what goes, clears what does not open of both tenants, and keeps what does. A run killed after one tenant
// is finished by running it again, and status says so meanwhile. Mutations caught: the mark not set, or cleared before the end.
func TestDeclareLostOfSeeds(t *testing.T) {
	f := newFake(t)
	lost(f)
	l, err := lose(t, f, keyring.DomainUserTOTP, 1)
	if err != nil {
		t.Fatal(err)
	}
	plan := strings.Join(l.Plan, "\n")
	for _, want := range []string{"users.totp_secret_ct: 3 values name key 1", "those the key in place cannot open are lost", "authenticator", "passkey"} {
		if !strings.Contains(plan, want) {
			t.Errorf("the plan does not say %q:\n%s", want, plan)
		}
	}
	if l.Phrase != "lose user_totp 1" {
		t.Errorf("phrase %q", l.Phrase)
	}
	f.noKeys("the plan", plan)

	// Killed after the first tenant.
	f.killAt = f.step + 2 // the mark, then the first tenant
	died := func() (died bool) {
		defer func() {
			if p := recover(); p != nil {
				died = true
			}
		}()
		_ = GiveUp(context.Background(), f, l, &strings.Builder{})
		return false
	}()
	if !died || len(f.values[keyring.DomainUserTOTP]) != 2 {
		t.Fatalf("died %v, values %v", died, f.values[keyring.DomainUserTOTP])
	}
	f.killAt = 0
	if _, text := report(f); !strings.Contains(text, "a declare-lost stopped half way: `sudo ctrlz keys declare-lost user_totp --key-number 1`") {
		t.Errorf("status does not say the run stopped:\n%s", text)
	}
	l, err = lose(t, f, keyring.DomainUserTOTP, 1)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := GiveUp(context.Background(), f, l, &out); err != nil {
		t.Fatal(err)
	}
	if got := f.values[keyring.DomainUserTOTP]; len(got) != 1 || got[0].lost {
		t.Errorf("values left %v, want the one that opens", got)
	}
	if !strings.Contains(out.String(), "1 stored values still name key 1") {
		t.Errorf("the one left is not said:\n%s", out.String())
	}
	if r, _ := f.Record(keyring.DomainUserTOTP); r.Lost != 0 {
		t.Errorf("the mark stays: %d", r.Lost)
	}
}

// A container command that failed after clearing some tenants leaves the mark; one that refused without a change does not.
func TestDeclareLostFailures(t *testing.T) {
	f := newFake(t)
	lost(f)
	f.fail["giveup-after-one"] = errors.New("exit 1")
	l, err := lose(t, f, keyring.DomainUserTOTP, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := GiveUp(context.Background(), f, l, &strings.Builder{}); err == nil {
		t.Fatal("a failed command passed")
	}
	if r, _ := f.Record(keyring.DomainUserTOTP); r.Lost != 1 {
		t.Errorf("the mark is %d after a run that changed some tenants", r.Lost)
	}

	f = newFake(t)
	lost(f)
	f.fail["giveup"] = errors.New("exit 1")
	l, _ = lose(t, f, keyring.DomainUserTOTP, 1)
	if err := GiveUp(context.Background(), f, l, &strings.Builder{}); err == nil {
		t.Fatal("a refused command passed")
	}
	if r, _ := f.Record(keyring.DomainUserTOTP); r.Lost != 0 {
		t.Errorf("the mark stays after a command that changed nothing")
	}
}

// A MAC key that is not in the file is recorded as lost, and nothing else happens.
func TestDeclareLostOfAMacKeyRecordsIt(t *testing.T) {
	f := newFake(t)
	delete(f.files, keyring.DomainAdminMAC)
	l, err := lose(t, f, keyring.DomainAdminMAC, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(l.Plan, "\n"), "admin device markers") {
		t.Errorf("the plan does not name what ends:\n%s", strings.Join(l.Plan, "\n"))
	}
	if err := GiveUp(context.Background(), f, l, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.notes, []string{"key.declared_lost admin_mac 1"}) || !slices.Equal(f.calls, []string{"note admin_mac", "record admin_mac"}) {
		t.Errorf("notes %v, calls %v", f.notes, f.calls)
	}
	f.fail["note"] = errors.New("exit 1")
	if err := GiveUp(context.Background(), f, l, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "nothing was recorded") {
		t.Errorf("a failed note: %v", err)
	}
}

// A loss that changes nothing stored is not asked for again while the rows still name the number: status says what is left,
// and a second declaration is told that there is one already. Mutations caught: the number not recorded, the record not read
// by status, and every missing number taken as recorded once one is.
func TestStatusAfterALossThatChangesNothingStored(t *testing.T) {
	d := keyring.DomainDOHToken
	f := newFake(t)
	f.values[d] = []value{{column: "endpoints.doh_token_ct", n: 2, tenant: "a", lost: true}, {column: "endpoints.doh_token_ct", n: 2, tenant: "b", lost: true}}
	r, text := report(f)
	if next := domainOf(t, r, d).Next; !strings.Contains(next, "declare-lost doh_token --key-number 2") || !strings.Contains(next, "rotates the Resolver") {
		t.Fatalf("before the declaration: %q\n%s", next, text)
	}
	l, err := lose(t, f, d, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := GiveUp(context.Background(), f, l, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	r, text = report(f)
	got := domainOf(t, r, d)
	if got.Class != ClassMissing || strings.Contains(got.Next, "declare-lost") || !strings.Contains(got.Next, "the loss of key 2 is recorded (2026-12-01)") || !strings.Contains(got.Next, "rotates the Resolver") {
		t.Errorf("class %d, next %q\n%s", got.Class, got.Next, text)
	}
	if l, err = lose(t, f, d, 2); err != nil || !strings.Contains(strings.Join(l.Plan, "\n"), "already recorded on 2026-12-01") {
		t.Errorf("a second declaration: %v\n%s", err, strings.Join(l.Plan, "\n"))
	}
	// Another number of the domain that is lost and not recorded is still asked for.
	f.values[d] = append(f.values[d], value{column: "endpoints.doh_token_ct", n: 3, tenant: "b", lost: true})
	r, _ = report(f)
	if next := domainOf(t, r, d).Next; !strings.Contains(next, "declare-lost doh_token --key-number 3") {
		t.Errorf("next: %q", next)
	}
}

// A container that cannot answer leaves the domain unknown, and a value that is known to be unreadable elsewhere is still said
// over it. Mutations caught: a failed check read as healthy, and the unknown class hiding a missing key.
func TestStatusWhenAContainerCannotCheck(t *testing.T) {
	f := newFake(t)
	stored(f, keyring.DomainUserTOTP, "users.totp_secret_ct")
	f.fail["opens"] = errors.New("exit 1")
	r, text := report(f)
	if d := domainOf(t, r, keyring.DomainUserTOTP); d.Class != ClassUnknown || r.Class() != ClassUnknown || !strings.Contains(d.Next, "could not be checked") {
		t.Errorf("class %d of the report:\n%s", r.Class(), text)
	}
	if strings.Contains(text, "all open") {
		t.Errorf("unchecked values are reported as open:\n%s", text)
	}
	f.values[keyring.DomainAuthMAC] = []value{{column: "endpoints.doh_token_ct", n: 3, tenant: "a"}}
	f.values[keyring.DomainDOHToken] = []value{{column: "endpoints.doh_token_ct", n: 3, tenant: "a"}}
	if r, text = report(f); r.Class() != ClassMissing {
		t.Errorf("class %d, want the missing key over the unchecked one:\n%s", r.Class(), text)
	}
}

// A line that was put back by hand is read by no container until it is started again, so the report says how.
func TestStatusSaysToRecreateAfterALineIsPutBack(t *testing.T) {
	f := newFake(t)
	f.values[keyring.DomainInviteSign] = nil
	f.values[keyring.DomainDOHToken] = []value{{column: "endpoints.doh_token_ct", n: 3, tenant: "a"}, {column: "endpoints.doh_token_ct", n: 3, tenant: "b"}}
	r, _ := report(f)
	if next := domainOf(t, r, keyring.DomainDOHToken).Next; !strings.Contains(next, "host-compose.sh key-recreate api`") {
		t.Errorf("next: %q", next)
	}
}

// The count lines of the containers: everything else is passed over, and an answer without its end is refused. Mutations caught:
// a cut answer read as complete, and a line that does not read skipped.
func TestParseOpened(t *testing.T) {
	got, err := ParseOpened(" Container x Creating\noc|sms_gateways.credentials_ct|1|3|2\noc|sms_gateways.credentials_ct|2|1|1\nsome log line\noc|end\n")
	if err != nil || got[1] != (Opened{3, 2}) || got[2] != (Opened{1, 1}) || len(got) != 2 {
		t.Fatalf("%v, %v", got, err)
	}
	if got, err = ParseOpened("oc|end\n"); err != nil || len(got) != 0 {
		t.Fatalf("no values: %v, %v", got, err)
	}
	for _, bad := range []string{"", "oc|a|1|1|1\n", "oc|a|1|1\noc|end", "oc|a|x|1|1\noc|end", "oc|a|1|1|2\noc|end", "oc|a|1|-1|0\noc|end", "oc|a|70000|1|1\noc|end"} {
		if _, err := ParseOpened(bad); err == nil {
			t.Errorf("%q was read", bad)
		}
	}
}

// An earlier run that was cut after its last tenant has nothing left to clear: status does not ask for it again, and the command
// takes the mark away without asking. Mutations caught: the mark read without the rows, and PlanLoss refusing "nothing is lost"
// for ever.
func TestDeclareLostCutAfterTheLastTenant(t *testing.T) {
	f := newFake(t)
	f.values[keyring.DomainUserTOTP] = []value{
		{column: "users.totp_secret_ct", n: 1, tenant: "a", lost: true},
		{column: "users.totp_secret_ct", n: 1, tenant: "b", lost: true},
	}
	l, err := lose(t, f, keyring.DomainUserTOTP, 1)
	if err != nil {
		t.Fatal(err)
	}
	f.killAt = f.step + 3 // the mark, then both tenants
	func() {
		defer func() {
			if p := recover(); p == nil {
				t.Fatal("the run did not die")
			}
		}()
		_ = GiveUp(context.Background(), f, l, &strings.Builder{})
	}()
	f.killAt = 0
	if r, _ := f.Record(keyring.DomainUserTOTP); r.Lost != 1 || len(f.values[keyring.DomainUserTOTP]) != 0 {
		t.Fatalf("mark %d, values %v", r.Lost, f.values[keyring.DomainUserTOTP])
	}
	r, text := report(f)
	if r.Class() != ClassOK || strings.Contains(text, "stopped half way") {
		t.Errorf("class %d:\n%s", r.Class(), text)
	}
	l, err = lose(t, f, keyring.DomainUserTOTP, 1)
	if err != nil || !l.Finished {
		t.Fatalf("%v, %+v", err, l)
	}
	var out strings.Builder
	if err := GiveUp(context.Background(), f, l, &out); err != nil || !strings.Contains(out.String(), "had finished") {
		t.Fatalf("%v: %q", err, out.String())
	}
	if r, _ := f.Record(keyring.DomainUserTOTP); r.Lost != 0 {
		t.Errorf("the mark stays: %d", r.Lost)
	}
}

// The recovery of a lost sms_cred key: the declaration drops only what waits, says truthfully that an active credential which
// does not open has to be entered again, and orders that before `rekey`, which cannot re-encrypt it. Mutations caught: the old
// line that every value left opens, and the order with `rekey` first.
func TestDeclareLostOfAnActiveGatewayCredential(t *testing.T) {
	f := newFake(t)
	f.values[keyring.DomainSMSCred] = []value{
		{column: "sms_gateways.credentials_ct", n: 1, tenant: "a", lost: true},
		{column: "sms_gateways.credentials_pending_ct", n: 1, tenant: "b", lost: true},
	}
	l, err := lose(t, f, keyring.DomainSMSCred, 1)
	if err != nil {
		t.Fatal(err)
	}
	plan := strings.Join(l.Plan, "\n")
	if i, j := strings.Index(plan, "sms confirm"), strings.Index(plan, "rekey sms_cred"); i < 0 || j < i {
		t.Errorf("the plan does not put the confirmation before the rekey:\n%s", plan)
	}
	var out strings.Builder
	if err := GiveUp(context.Background(), f, l, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "did not open is NOT cleared") || strings.Contains(out.String(), "need nothing") {
		t.Errorf("%q", out.String())
	}
	if _, err, _ := f.run(Options{Domain: keyring.DomainSMSCred}); err == nil {
		t.Fatal("a rekey over a credential that does not open passed")
	}
	// The credential is entered again and confirmed: it is sealed under the newest key.
	f.values[keyring.DomainSMSCred] = []value{{column: "sms_gateways.credentials_ct", n: 2, tenant: "a"}}
	out2, err, _ := f.run(Options{Domain: keyring.DomainSMSCred})
	if err != nil || !out2.Done() {
		t.Fatalf("%v, %+v", err, out2.Kept)
	}
}

// A container command that changed nothing is a refusal (the host's exit 1), for a container and for the audit note alike.
// Mutation caught: every failure answered as "stopped part way".
func TestDeclareLostThatChangedNothingIsARefusal(t *testing.T) {
	f := newFake(t)
	lost(f)
	f.fail["giveup"] = errors.New("exit 1")
	l, err := lose(t, f, keyring.DomainUserTOTP, 1)
	if err != nil {
		t.Fatal(err)
	}
	var refusal *Refusal
	if err := GiveUp(context.Background(), f, l, &strings.Builder{}); !errors.As(err, &refusal) {
		t.Errorf("a container that refused: %v", err)
	}
	f = newFake(t)
	delete(f.files, keyring.DomainAdminMAC)
	f.fail["note"] = errors.New("exit 1")
	if l, err = lose(t, f, keyring.DomainAdminMAC, 1); err != nil {
		t.Fatal(err)
	}
	if err := GiveUp(context.Background(), f, l, &strings.Builder{}); !errors.As(err, &refusal) {
		t.Errorf("a failed note: %v", err)
	}
	f = newFake(t)
	lost(f)
	f.fail["probe"] = errors.New("exit 2")
	if _, err := lose(t, f, keyring.DomainUserTOTP, 1); !errors.As(err, &refusal) || !strings.Contains(err.Error(), "older release") {
		t.Errorf("an older release: %v", err)
	}
}
