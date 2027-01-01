//go:build linux

package hostcli

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// ---- keys status, keys declare-lost, rekey (p7-admin-ops 10.10.9) --------------------------------------
//
// The order and the refusals of the steps are tested in internal/hostops/keyops against a fake host; the containers and the
// database are tested on a real stack (scripts/compose-restore-e2e.sh). Here: the command lines, the exit codes, the guards
// every command shares and the files the commands leave.

// keyRunner is the host's two scripts: the counts of the database, and every other verb recorded.
type keyRunner struct {
	counts string
	down   bool
	verbs  []string
	// old is a release with no key commands: its script answers an unknown verb with 2.
	old bool
	// answers is what a verb prints, by its words.
	answers map[string]string
}

func (r *keyRunner) RunStdin(_ context.Context, _ io.Reader, _ string, args ...string) ([]byte, error) {
	if args[1] == "psql" {
		if r.down {
			return nil, &hostops.ExitError{Name: "sh", Code: 1}
		}
		return []byte(r.counts), nil
	}
	verb := strings.Join(args[1:], " ")
	if verb == "key-verbs" { // the probe changes nothing and is not one of the steps
		if r.old {
			return nil, &hostops.ExitError{Name: "sh", Code: 2}
		}
		return nil, nil
	}
	r.verbs = append(r.verbs, verb)
	return []byte(r.answers[verb]), nil
}

func (r *keyRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return r.RunStdin(ctx, nil, name, args...)
}

type keyBox struct {
	*box
	run  *keyRunner
	ops  string
	keys [][]byte
}

func newKeyBox(t *testing.T) *keyBox {
	t.Helper()
	b := &keyBox{box: newBox(t), run: &keyRunner{}}
	d := filepath.Dir(b.secrets)
	b.ops = filepath.Join(d, "ops")
	if err := os.MkdirAll(b.secrets, 0o700); err != nil {
		t.Fatal(err)
	}
	root := bytes.Repeat([]byte{0x6b}, 32)
	if err := os.WriteFile(filepath.Join(b.secrets, keyring.RootFileName), root, 0o400); err != nil {
		t.Fatal(err)
	}
	b.keys = append(b.keys, root)
	rs := secret.NewBytes(root)
	for _, dom := range keyring.Domains() {
		text, err := keyring.FileText(rs, dom, 1)
		if err != nil {
			t.Fatal(err)
		}
		b.write(dom, text.Reveal())
	}
	return b
}

func (b *keyBox) write(domain string, text []byte) {
	b.t.Helper()
	p := filepath.Join(b.secrets, keyring.FileName(domain))
	_ = os.Remove(p)
	if err := os.WriteFile(p, text, 0o444); err != nil {
		b.t.Fatal(err)
	}
}

func (b *keyBox) file(domain string) []uint16 {
	b.t.Helper()
	n, err := keyring.FileNumbers(domain, read(b.t, filepath.Join(b.secrets, keyring.FileName(domain))))
	if err != nil {
		b.t.Fatal(err)
	}
	return n
}

func (b *keyBox) env() Env {
	e := b.box.env(true)
	d := filepath.Dir(b.secrets)
	e.Backup = BackupDeps{
		Paths:   backup.Paths{Ops: b.ops, Repo: filepath.Join(d, "repo"), Conf: filepath.Join(d, "conf"), SecretsDir: b.secrets},
		Run:     b.run,
		Release: func() string { return "1.0.0" },
	}
	return e
}

func (b *keyBox) cli(args ...string) int {
	code := Run(context.Background(), args, b.env())
	b.canary(args)
	return code
}

// canary fails when the output, a verb or a record holds a key line or the root.
func (b *keyBox) canary(args []string) {
	b.t.Helper()
	files, _ := filepath.Glob(filepath.Join(b.secrets, "kek_*"))
	for _, f := range files {
		for _, line := range strings.Split(string(read(b.t, f)), "\n") {
			if _, key, ok := strings.Cut(line, " "); ok && !strings.HasPrefix(line, "#") {
				b.keys = append(b.keys, []byte(key))
			}
		}
	}
	all := b.stdout.String() + b.stderr.String() + strings.Join(b.run.verbs, "\n")
	records, _ := filepath.Glob(filepath.Join(b.ops, "keys-*.json"))
	for _, r := range records {
		all += string(read(b.t, r))
	}
	for _, k := range b.keys {
		if strings.Contains(all, string(k)) || strings.Contains(all, base64.RawURLEncoding.EncodeToString(k)) {
			b.t.Errorf("ctrlz-host %v printed, passed or recorded a key", args)
			return
		}
	}
}

// status answers 0 with nothing to do, 13 with a rotation open, 14 with a key that rows name and no file holds, and 1 when the
// database cannot be read. Mutations caught: the codes of two classes swapped, or a failure answering 0.
func TestKeysStatusExitCodes(t *testing.T) {
	b := newKeyBox(t)
	if code := b.cli("keys", "status"); code != ExitOK || !strings.Contains(b.stdout.String(), "cert_wrap\n  reserved") {
		t.Fatalf("fresh: %d\n%s%s", code, b.stdout.String(), b.stderr.String())
	}
	b.run.counts = "kn|user_totp|users.totp_secret_ct|2|4\n"
	if code := b.cli("keys", "status"); code != ExitKeysMissing || !strings.Contains(b.stdout.String(), "declare-lost user_totp --key-number 2") {
		t.Fatalf("missing: %d\n%s", code, b.stdout.String())
	}
	b.run.down = true
	if code := b.cli("keys", "status"); code != ExitFailed {
		t.Fatalf("database down: %d", code)
	}
	b.run.down, b.run.counts = false, ""
	rs := secret.NewBytes(bytes.Repeat([]byte{0x6b}, 32))
	text, err := keyring.FileText(rs, keyring.DomainAdminMAC, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	b.write(keyring.DomainAdminMAC, text.Reveal())
	if code := b.cli("keys", "status"); code != ExitKeysPending {
		t.Fatalf("an older key: %d\n%s", code, b.stdout.String())
	}
	// It takes no lock: a status read while another command runs.
	held, err := hostlock.Acquire(context.Background(), b.lock, "ctrlz-host upgrade", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	if code := b.cli("keys", "status"); code != ExitKeysPending || len(b.run.verbs) != 0 {
		t.Errorf("under a held lock: %d, verbs %v", code, b.run.verbs)
	}
}

// rekey writes the new key file readable by the containers, notes the rotation before it, and runs the verbs of the domain in
// their order. A server with no backup keeps the older key until --no-backup says otherwise.
func TestRekeyOnTheHost(t *testing.T) {
	b := newKeyBox(t)
	if code := b.cli("rekey", "auth_mac", "--yes"); code != ExitKeysPending {
		t.Fatalf("auth_mac: %d\n%s%s", code, b.stdout.String(), b.stderr.String())
	}
	want := []string{"admin audit-note key.rotated --domain auth_mac --key-number 2", "key-recreate api"}
	if !slices.Equal(b.run.verbs, want) || !slices.Equal(b.file("auth_mac"), []uint16{1, 2}) {
		t.Fatalf("verbs %q, file %v", b.run.verbs, b.file("auth_mac"))
	}
	st, err := os.Stat(filepath.Join(b.secrets, "kek_auth_mac"))
	if err != nil || st.Mode().Perm() != 0o444 {
		t.Errorf("kek_auth_mac is %v, want 0444", st.Mode())
	}

	b.run.verbs = nil
	if code := b.cli("rekey", "user_totp", "--yes"); code != ExitKeysPending || !strings.Contains(b.stdout.String(), "--no-backup") {
		t.Fatalf("user_totp with no backup: %d\n%s%s", code, b.stdout.String(), b.stderr.String())
	}
	b.run.verbs = nil
	if code := b.cli("rekey", "user_totp", "--no-backup", "--yes"); code != ExitOK {
		t.Fatalf("--no-backup: %d\n%s%s", code, b.stdout.String(), b.stderr.String())
	}
	want = []string{"keytool-reap", "keytool-rekey", "admin audit-note key.rotated --domain user_totp --key-number 2", "key-recreate api"}
	if !slices.Equal(b.run.verbs, want) || !slices.Equal(b.file("user_totp"), []uint16{2}) {
		t.Fatalf("verbs %q, file %v", b.run.verbs, b.file("user_totp"))
	}

	b.run.verbs = nil
	if code := b.cli("rekey", "invite_sign", "--early", "--yes"); code != ExitKeysPending {
		t.Fatalf("invite_sign: %d\n%s%s", code, b.stdout.String(), b.stderr.String())
	}
	pub := read(t, filepath.Join(b.secrets, "pub_invite_sign"))
	if !bytes.Contains(pub, []byte("\n2 ")) {
		t.Errorf("the public half does not hold key 2: %q", pub)
	}
}

// Nothing runs without a yes, and a key is given up only for the exact line. Mutations caught: a default of yes, and a check of
// the answer that takes any word.
func TestKeyCommandsAskFirst(t *testing.T) {
	b := newKeyBox(t)
	for _, answer := range []string{"", "n\n", "yess\n"} {
		b.stdin = answer
		if code := b.cli("rekey", "admin_mac"); code != ExitNoConfirm || len(b.run.verbs) != 0 || !slices.Equal(b.file("admin_mac"), []uint16{1}) {
			t.Fatalf("answer %q: %d, verbs %v", answer, code, b.run.verbs)
		}
	}
	_ = os.Remove(filepath.Join(b.secrets, "kek_admin_mac"))
	for _, answer := range []string{"", "y\n", "yes\n", "lose admin_mac 2\n", "lose auth_mac 1\n"} {
		b.stdin = answer
		if code := b.cli("keys", "declare-lost", "admin_mac", "--key-number", "1"); code != ExitNoConfirm || len(b.run.verbs) != 0 {
			t.Fatalf("answer %q: %d, verbs %v", answer, code, b.run.verbs)
		}
	}
	b.stdin = "lose admin_mac 1\n"
	if code := b.cli("keys", "declare-lost", "admin_mac", "--key-number", "1"); code != ExitOK {
		t.Fatalf("declare-lost: %d\n%s", code, b.stderr.String())
	}
	if want := []string{"admin audit-note key.declared_lost --domain admin_mac --key-number 1"}; !slices.Equal(b.run.verbs, want) {
		t.Errorf("verbs %q", b.run.verbs)
	}
}

// A seed loss runs the tools container after its leftovers are removed.
func TestDeclareLostOfSeedsOnTheHost(t *testing.T) {
	b := newKeyBox(t)
	b.run.counts = "kn|user_totp|users.totp_secret_ct|9|2\n"
	b.stdin = "lose user_totp 9\n"
	if code := b.cli("keys", "declare-lost", "user_totp", "--key-number", "9"); code != ExitOK {
		t.Fatalf("%d\n%s%s", code, b.stdout.String(), b.stderr.String())
	}
	if want := []string{"keytool-reap", "keytool-declare-lost 9"}; !slices.Equal(b.run.verbs, want) {
		t.Errorf("verbs %q", b.run.verbs)
	}
}

// Both commands that change keys refuse with another command holding the host, with a restore or an upgrade open, and as not
// root; a second run at the same time is the held lock. Mutations caught: each guard removed.
func TestKeyChangesAreGuarded(t *testing.T) {
	commands := [][]string{{"rekey", "doh_token", "--yes"}, {"keys", "declare-lost", "admin_mac", "--key-number", "1"}}
	cases := map[string]struct {
		set  func(*keyBox) func()
		code int
		want string
	}{
		"not root": {set: func(b *keyBox) func() { b.facts.Euid = 1000; return func() {} }, code: 20},
		"the lock is held": {set: func(b *keyBox) func() {
			held, err := hostlock.Acquire(context.Background(), b.lock, "ctrlz-host rekey", 0)
			if err != nil {
				b.t.Fatal(err)
			}
			return func() { _ = held.Release() }
		}, code: ExitLockBusy, want: "ctrlz-host rekey"},
		"a restore is open": {set: func(b *keyBox) func() {
			if err := os.WriteFile(b.restore, []byte(`{"started_at":"2026-12-01T09:00:00Z"}`), 0o644); err != nil {
				b.t.Fatal(err)
			}
			return func() {}
		}, code: ExitRestore},
		"an upgrade is open": {set: func(b *keyBox) func() {
			if err := (hostops.UpgradeStateStore{Dir: b.ops}).Write(&hostops.UpgradeState{}); err != nil {
				b.t.Fatal(err)
			}
			return func() {}
		}, code: ExitNotReady, want: "upgrade --abandon"},
	}
	for name, c := range cases {
		for _, args := range commands {
			t.Run(name+" "+args[0], func(t *testing.T) {
				b := newKeyBox(t)
				_ = os.Remove(filepath.Join(b.secrets, "kek_admin_mac"))
				b.stdin = "lose admin_mac 1\n"
				defer c.set(b)()
				code := b.cli(args...)
				if code != c.code || !strings.Contains(b.stderr.String(), c.want) {
					t.Errorf("exit %d, want %d: %q", code, c.code, b.stderr.String())
				}
				if len(b.run.verbs) != 0 || !slices.Equal(b.file("doh_token"), []uint16{1}) {
					t.Errorf("something ran: %v", b.run.verbs)
				}
			})
		}
	}
	// An upgrade that ended does not hold anything.
	b := newKeyBox(t)
	if err := (hostops.UpgradeStateStore{Dir: b.ops}).Write(&hostops.UpgradeState{Ended: true, State: "ok"}); err != nil {
		t.Fatal(err)
	}
	if code := b.cli("rekey", "doh_token", "--yes"); code != ExitKeysPending && code != ExitOK {
		t.Errorf("after an ended upgrade: %d %q", code, b.stderr.String())
	}
}

// The command lines. Nothing runs for any of them.
func TestKeyCommandUsage(t *testing.T) {
	b := newKeyBox(t)
	for _, args := range [][]string{
		{"keys", "status", "x"}, {"keys", "declare-lost"}, {"keys", "declare-lost", "admin_mac"}, {"keys", "declare-lost", "nope", "--key-number", "1"},
		{"keys", "declare-lost", "admin_mac", "--key-number", "0"}, {"keys", "declare-lost", "admin_mac", "--key-number", "70000"},
		{"keys", "declare-lost", "admin_mac", "--key-number", "1", "--yes"}, {"rekey"}, {"rekey", "nope"}, {"rekey", "auth_mac", "admin_mac"},
		{"rekey", "auth_mac", "--force"},
	} {
		if code := b.cli(args...); code != ExitUsage {
			t.Errorf("%v: %d", args, code)
		}
	}
	if len(b.run.verbs) != 0 {
		t.Errorf("verbs %v", b.run.verbs)
	}
}

// Claim links end only for the typed line, which --yes does not answer; the two questions share one input. Mutations caught: the
// phrase answered by --yes, and a second reader that loses the line the first had buffered.
func TestRekeyEndClaimLinksOnTheHost(t *testing.T) {
	for _, c := range []struct {
		name, stdin string
		args        []string
		code        int
		file        []uint16
	}{
		{name: "yes is not the phrase", stdin: "y\n", args: []string{"--yes"}, code: ExitNoConfirm, file: []uint16{1}},
		{name: "another count", stdin: "end claim links 3\n", args: []string{"--yes"}, code: ExitNoConfirm, file: []uint16{1}},
		{name: "the phrase under --yes", stdin: "end claim links 2\n", args: []string{"--yes"}, code: ExitOK, file: []uint16{2}},
		{name: "both answers", stdin: "y\nend claim links 2\n", code: ExitOK, file: []uint16{2}},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newKeyBox(t)
			b.run.counts = "cl|1|2\n"
			b.stdin = c.stdin
			args := append([]string{"rekey", "auth_mac", "--early", "--no-backup", "--end-claim-links"}, c.args...)
			if code := b.cli(args...); code != c.code || !slices.Equal(b.file("auth_mac"), c.file) {
				t.Fatalf("%d, file %v\n%s%s", code, b.file("auth_mac"), b.stdout.String(), b.stderr.String())
			}
		})
	}
}

// The record's times hold for the key file they were noted for, by its write time on a real file system: a second run over the
// same file starts nothing again, and a file written since (here with the same lines, as a copy put back) is started again.
// Mutations caught: a write time that does not survive the record, and one that is not compared.
func TestRekeyTimesHoldForTheFileTheyWereNotedFor(t *testing.T) {
	b := newKeyBox(t)
	if code := b.cli("rekey", "admin_mac", "--yes"); code != ExitKeysPending {
		t.Fatalf("%d\n%s%s", code, b.stdout.String(), b.stderr.String())
	}
	b.run.verbs = nil
	if code := b.cli("rekey", "admin_mac", "--yes"); code != ExitKeysPending || len(b.run.verbs) != 0 {
		t.Fatalf("over the same file: %d, verbs %q", code, b.run.verbs)
	}
	p := filepath.Join(b.secrets, "kek_admin_mac")
	text := read(t, p)
	b.write(keyring.DomainAdminMAC, text)
	// A file system with coarse times could give the copy the old one.
	later := time.Now().Add(time.Minute)
	if err := os.Chtimes(p, later, later); err != nil {
		t.Fatal(err)
	}
	if code := b.cli("rekey", "admin_mac", "--yes"); code != ExitKeysPending || !slices.Equal(b.run.verbs, []string{"key-recreate admin"}) {
		t.Errorf("over a file written since: %d, verbs %q", code, b.run.verbs)
	}
}

// A key number that rows name and the file does not hold is derived only for the typed line, which --yes does not answer.
// Mutation caught: the line not asked for on the command line.
func TestRekeyAsksForANumberThatRowsNameOnTheHost(t *testing.T) {
	b := newKeyBox(t)
	b.run.counts = "kn|doh_token|endpoints.doh_token_ct|2|2\n"
	b.stdin = "y\n"
	if code := b.cli("rekey", "doh_token", "--yes", "--no-backup"); code != ExitNoConfirm || !slices.Equal(b.file("doh_token"), []uint16{1}) {
		t.Fatalf("%d, file %v", code, b.file("doh_token"))
	}
	b.stdin = "y\nderive key 2 of doh_token\n"
	if code := b.cli("rekey", "doh_token", "--no-backup"); code != ExitOK || !slices.Equal(b.file("doh_token"), []uint16{2}) {
		t.Errorf("%d, file %v\n%s%s", code, b.file("doh_token"), b.stdout.String(), b.stderr.String())
	}
}

// `keys status` asks the container that holds a key whether the stored values open: a number alone says nothing after a total
// loss. Mutations caught: the answer not asked for, and a cut answer read as healthy.
func TestKeysStatusAsksWhetherValuesOpen(t *testing.T) {
	b := newKeyBox(t)
	b.run.counts = "kn|admin_totp|admin_users.totp_secret_ct|1|1\n"
	verb := "admin-key-counts admin_totp"
	b.run.answers = map[string]string{verb: "oc|admin_users.totp_secret_ct|1|1|0\noc|end\n"}
	if code := b.cli("keys", "status"); code != ExitKeysMissing || !strings.Contains(b.stdout.String(), "do NOT open") {
		t.Fatalf("a value that does not open: %d\n%s", code, b.stdout.String())
	}
	if want := []string{verb}; !slices.Equal(b.run.verbs, want) {
		t.Errorf("verbs %q", b.run.verbs)
	}
	b.run.answers[verb] = "oc|admin_users.totp_secret_ct|1|1|1\noc|end\n"
	if code := b.cli("keys", "status"); code != ExitOK {
		t.Errorf("all open: %d\n%s", code, b.stdout.String())
	}
	b.run.answers[verb] = "oc|admin_users.totp_secret_ct|1|1|1\n"
	if code := b.cli("keys", "status"); code != ExitFailed {
		t.Errorf("a cut answer: %d\n%s", code, b.stdout.String())
	}
}

// After a rollback to a release without the verbs, rekey refuses before it writes a key, and declare-lost of a container domain
// before it asks. Mutation caught: the probe dropped, so the file changes and every run ends 4.
func TestKeyCommandsOnAnOlderRelease(t *testing.T) {
	b := newKeyBox(t)
	b.run.old = true
	if code := b.cli("rekey", "auth_mac", "--yes"); code != ExitFailed || !strings.Contains(b.stderr.String(), "older release") {
		t.Fatalf("%d: %q", code, b.stderr.String())
	}
	b.run.counts = "kn|user_totp|users.totp_secret_ct|9|2\n"
	b.stdin = "lose user_totp 9\n"
	if code := b.cli("keys", "declare-lost", "user_totp", "--key-number", "9"); code != ExitFailed {
		t.Errorf("declare-lost: %d", code)
	}
	if len(b.run.verbs) != 0 || !slices.Equal(b.file("auth_mac"), []uint16{1}) {
		t.Errorf("something ran: %v", b.run.verbs)
	}
}
