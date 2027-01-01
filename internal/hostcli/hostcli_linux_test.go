//go:build linux

package hostcli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

var now = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

type box struct {
	t           *testing.T
	secrets     string
	trustDir    string
	out         string
	lock        string
	restore     string
	stdin       string
	facts       hostcheck.Facts
	recreated   [][]string
	recreateErr error
	nodes       func() ([]trust.NodeRoot, error)
	// opsDir, when set, is the ops directory the command reads upgrade.json from.
	opsDir string
	// notes answers the audit note of a key rotation (callRunner of unlockuser_linux_test.go); failNote makes it refuse.
	notes    callRunner
	failNote bool
	stdout   bytes.Buffer
	stderr   bytes.Buffer
}

func newBox(t *testing.T) *box {
	d := t.TempDir()
	return &box{
		t: t, secrets: filepath.Join(d, "secrets"), trustDir: filepath.Join(d, "trust"), out: filepath.Join(d, "out"),
		lock: filepath.Join(d, "lock"), restore: filepath.Join(d, "restore.json"),
		facts: hostcheck.Facts{Euid: 0, OSRelease: "ID=ubuntu\nVERSION_ID=\"24.04\"\n", Arch: "amd64", PID1: "systemd"},
	}
}

func (b *box) env(withRecreate bool) Env {
	b.stdout.Reset()
	b.stderr.Reset()
	e := Env{
		Stdin: strings.NewReader(b.stdin), Stdout: &b.stdout, Stderr: &b.stderr, Now: func() time.Time { return now },
		Facts: func() hostcheck.Facts { return b.facts }, SecretsDir: b.secrets, TrustDir: b.trustDir,
		LockPath: b.lock, RestorePath: b.restore, LockWait: 150 * time.Millisecond,
	}
	b.notes.fail = 0
	if b.failNote {
		b.notes.fail = len(b.notes.calls) + 1
	}
	e.Backup.Run = &b.notes
	e.Backup.Paths.Ops = b.opsDir
	if b.nodes != nil {
		e.NodeRoots = func(context.Context) ([]trust.NodeRoot, error) { return b.nodes() }
	}
	if withRecreate {
		e.Recreate = func(_ context.Context, s []string) error {
			b.recreated = append(b.recreated, s)
			return b.recreateErr
		}
	}
	return e
}

func (b *box) run(withRecreate bool, args ...string) int {
	b.t.Helper()
	return Run(context.Background(), args, b.env(withRecreate))
}

func read(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func TestKeysMakesBothKeysAndTheirPublicHalves(t *testing.T) {
	b := newBox(t)
	if c := b.run(false, "keys", "--out", b.out); c != 0 {
		t.Fatalf("exit %d: %s", c, b.stderr.String())
	}
	for _, name := range []string{"policy_key", "catalog_key"} {
		priv, err := trust.ParsePrivate(read(t, filepath.Join(b.secrets, name)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, p := range []string{filepath.Join(b.secrets, name+"_pub"), filepath.Join(b.out, name+"_pub")} {
			pub, err := trust.ParsePublic(read(t, p))
			if err != nil || !pub.Equal(trust.PublicOf(priv)) {
				t.Errorf("%s: public half is not the key's: %v", p, err)
			}
		}
		if st, _ := os.Stat(filepath.Join(b.secrets, name)); st.Mode().Perm() != 0o444 {
			t.Errorf("%s mode %v: the containers read it as whatever user they run as", name, st.Mode().Perm())
		}
	}
	if st, _ := os.Stat(b.secrets); st.Mode().Perm() != 0o700 {
		t.Errorf("secrets directory mode %v", st.Mode().Perm())
	}
	// Nothing private on the terminal.
	if strings.Contains(b.stdout.String()+b.stderr.String(), "PRIVATE") {
		t.Errorf("a key reached the terminal")
	}
}

func TestKeysKeepsAnExistingKeyAndRefusesAMismatch(t *testing.T) {
	b := newBox(t)
	if c := b.run(false, "keys", "--out", b.out); c != 0 {
		t.Fatal(b.stderr.String())
	}
	before := read(t, filepath.Join(b.secrets, "policy_key"))
	beforePub := read(t, filepath.Join(b.out, "policy_key_pub"))
	if c := b.run(false, "keys", "--out", b.out); c != 0 {
		t.Fatalf("second run: %s", b.stderr.String())
	}
	if !bytes.Equal(before, read(t, filepath.Join(b.secrets, "policy_key"))) || !bytes.Equal(beforePub, read(t, filepath.Join(b.out, "policy_key_pub"))) {
		t.Errorf("a second run changed a key: a key replaced is a new identity")
	}
	if !strings.Contains(b.stdout.String(), "kept policy_key") {
		t.Errorf("the second run did not say it kept the key: %q", b.stdout.String())
	}
	// A public file of another key: refused, and nothing is changed.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, _ := trust.MarshalPublic(trust.PublicOf(other))
	if err := os.Remove(filepath.Join(b.secrets, "policy_key_pub")); err != nil {
		t.Fatal(err)
	}
	if err := replaceFile(filepath.Join(b.secrets, "policy_key_pub"), otherPub, 0o444); err != nil {
		t.Fatal(err)
	}
	if c := b.run(false, "keys", "--out", b.out); c != ExitFailed || !strings.Contains(b.stderr.String(), "does not belong") {
		t.Errorf("a public half of another key: exit %d, %q", c, b.stderr.String())
	}
	if !bytes.Equal(before, read(t, filepath.Join(b.secrets, "policy_key"))) {
		t.Errorf("the private key changed")
	}
	// A key file that is not a key is not replaced either.
	if err := replaceFile(filepath.Join(b.secrets, "catalog_key"), []byte("junk"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := replaceFile(filepath.Join(b.secrets, "policy_key_pub"), beforePub, 0o444); err != nil {
		t.Fatal(err)
	}
	if c := b.run(false, "keys", "--out", b.out); c != ExitFailed {
		t.Errorf("a junk key file: exit %d", c)
	}
	if string(read(t, filepath.Join(b.secrets, "catalog_key"))) != "junk" {
		t.Errorf("a file that is not a key was overwritten")
	}
}

func TestKeysRefusesBeforeItTouchesAnything(t *testing.T) {
	cases := map[string]struct {
		mut  func(b *box)
		code int
	}{
		"not root":    {func(b *box) { b.facts.Euid = 1000 }, hostcheck.CodeNotRoot},
		"Ubuntu 22":   {func(b *box) { b.facts.OSRelease = "ID=ubuntu\nVERSION_ID=\"22.04\"\n" }, hostcheck.CodeNotUbuntu},
		"arm64":       {func(b *box) { b.facts.Arch = "arm64" }, hostcheck.CodeNotAMD64},
		"not systemd": {func(b *box) { b.facts.PID1 = "init" }, hostcheck.CodeNoSystemd},
	}
	for name, c := range cases {
		b := newBox(t)
		c.mut(b)
		if got := b.run(false, "keys", "--out", b.out); got != c.code {
			t.Errorf("%s: exit %d, want %d", name, got, c.code)
		}
		if exists(b.secrets) || exists(b.out) {
			t.Errorf("%s: something was made before the checks", name)
		}
	}
	// The lock held by another command: the second one ends naming it, and makes nothing.
	b := newBox(t)
	held, err := hostlock.Acquire(context.Background(), b.lock, "ctrlz-host os upgrade", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	if got := b.run(false, "keys", "--out", b.out); got != ExitLockBusy || !strings.Contains(b.stderr.String(), "ctrlz-host os upgrade") {
		t.Errorf("lock held: exit %d, %q", got, b.stderr.String())
	}
	if exists(b.secrets) {
		t.Errorf("keys made files while another command held the lock")
	}
	// Usage.
	if got := b.run(false, "keys"); got != ExitUsage {
		t.Errorf("keys with no --out: %d", got)
	}
	if got := b.run(false, "keys", "--new", "acme"); got != ExitNotBuilt {
		t.Errorf("keys --new acme: %d", got)
	}
}

func TestKeysNewCatalogKeepsTheOldIdAsThePanelsUntilTheNewRoot(t *testing.T) {
	b := newBox(t)
	if c := b.run(false, "keys", "--out", b.out); c != 0 {
		t.Fatal(b.stderr.String())
	}
	oldPriv, _ := trust.ParsePrivate(read(t, filepath.Join(b.secrets, "catalog_key")))
	oldID := trust.KeyIDHex(trust.PublicOf(oldPriv))
	if err := os.MkdirAll(b.trustDir, 0o755); err != nil {
		t.Fatal(err)
	}
	offline := strings.Repeat("ab", 16)
	if err := os.WriteFile(filepath.Join(b.trustDir, trust.CatalogKeysFile), []byte(`{"panel":["`+oldID+`"],"offline":["`+offline+`"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	policyBefore := read(t, filepath.Join(b.secrets, "policy_key"))

	if c := b.run(false, "keys", "--new", "catalog", "--out", b.out); c != 0 {
		t.Fatalf("exit %d: %s", c, b.stderr.String())
	}
	newPriv, err := trust.ParsePrivate(read(t, filepath.Join(b.secrets, "catalog_key")))
	if err != nil {
		t.Fatal(err)
	}
	newID := trust.KeyIDHex(trust.PublicOf(newPriv))
	if newID == oldID {
		t.Fatalf("the key did not change")
	}
	pub, err := trust.ParsePublic(read(t, filepath.Join(b.secrets, "catalog_key_pub")))
	if err != nil || !pub.Equal(trust.PublicOf(newPriv)) {
		t.Errorf("catalog_key_pub is not the new key's")
	}
	if pub, _ := trust.ParsePublic(read(t, filepath.Join(b.out, "catalog_key_pub"))); !pub.Equal(trust.PublicOf(newPriv)) {
		t.Errorf("the public half for the offline machine is not the new key's")
	}
	// The old key is kept, by its id, and still parses.
	oldCopy := read(t, filepath.Join(b.secrets, "catalog_key."+oldID+".old"))
	if k, err := trust.ParsePrivate(oldCopy); err != nil || !trust.PublicOf(k).Equal(trust.PublicOf(oldPriv)) {
		t.Errorf("the old key's copy is not the old key")
	}
	ck, err := trust.ReadCatalogKeys(b.trustDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ck.Panel) != 2 || ck.Panel[0] == ck.Panel[1] || !(ck.Panel[0] == oldID || ck.Panel[1] == oldID) || !(ck.Panel[0] == newID || ck.Panel[1] == newID) {
		t.Errorf("panel list %v: want both the old and the new id", ck.Panel)
	}
	if len(ck.Offline) != 1 || ck.Offline[0] != offline {
		t.Errorf("offline list %v changed", ck.Offline)
	}
	if !bytes.Equal(policyBefore, read(t, filepath.Join(b.secrets, "policy_key"))) {
		t.Errorf("the policy key changed with the catalog key")
	}
	// Without a catalog_key there is nothing to replace.
	b2 := newBox(t)
	if c := b2.run(false, "keys", "--new", "catalog"); c != ExitFailed || exists(b2.secrets) && exists(filepath.Join(b2.secrets, "catalog_key")) {
		t.Errorf("--new catalog with no key: exit %d", c)
	}
}

// ---- root install ------------------------------------------------------------------

// rootBox is a host with keys, a first root that names them and the keys of the offline machine.
type rootBox struct {
	*box
	root    []ed25519.PrivateKey
	current *signv1.Root
}

func newRootBox(t *testing.T) *rootBox {
	b := newBox(t)
	if c := b.run(false, "keys", "--out", b.out); c != 0 {
		t.Fatal(b.stderr.String())
	}
	rb := &rootBox{box: b}
	for i := 0; i < 3; i++ {
		_, k, _ := ed25519.GenerateKey(rand.Reader)
		rb.root = append(rb.root, k)
	}
	pub := func(name string) ed25519.PublicKey {
		p, err := trust.ParsePublic(read(t, filepath.Join(b.secrets, name+"_pub")))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	var rootPubs []ed25519.PublicKey
	for _, k := range rb.root {
		rootPubs = append(rootPubs, trust.PublicOf(k))
	}
	r, err := trust.NewRoot(trust.InitInput{Now: now, RootPubs: rootPubs, PolicyPubs: []ed25519.PublicKey{pub("policy_key")}, CatalogPubs: []ed25519.PublicKey{pub("catalog_key")}})
	if err != nil {
		t.Fatal(err)
	}
	rb.current = r
	if err := os.MkdirAll(b.trustDir, 0o755); err != nil {
		t.Fatal(err)
	}
	rj, _ := trust.EncodeRoot(r)
	if err := os.WriteFile(filepath.Join(b.trustDir, trust.RootFile), rj, 0o644); err != nil {
		t.Fatal(err)
	}
	return rb
}

// rotation writes a rotation file signed by two root keys and returns its path.
func (rb *rootBox) rotation(in trust.RotateInput) string {
	rb.t.Helper()
	in.Old, in.Now = rb.current, now.Add(time.Hour)
	if in.Signers == nil {
		in.Signers = []ed25519.PrivateKey{rb.root[0], rb.root[1]}
	}
	rot, err := trust.Rotate(in)
	if err != nil {
		rb.t.Fatal(err)
	}
	enc, _ := trust.EncodeEnvelope(rot.Envelope)
	p := filepath.Join(rb.t.TempDir(), "root-2.json")
	if err := os.WriteFile(p, enc, 0o644); err != nil {
		rb.t.Fatal(err)
	}
	return p
}

func (rb *rootBox) installedVersion() uint64 {
	r, err := trust.ReadRootFile(filepath.Join(rb.trustDir, trust.RootFile))
	if err != nil {
		rb.t.Fatal(err)
	}
	return r.Version
}

func TestRootInstallWritesTheFilesAndRecreatesTheThreeServices(t *testing.T) {
	rb := newRootBox(t)
	file := rb.rotation(trust.RotateInput{})
	rb.stdin = "y\n"
	if c := rb.run(true, "root", "install", file); c != 0 {
		t.Fatalf("exit %d: %s", c, rb.stderr.String())
	}
	if rb.installedVersion() != 2 {
		t.Errorf("root.json is not version 2")
	}
	if !exists(filepath.Join(rb.trustDir, trust.RootsDir, "2.json")) {
		t.Errorf("roots/2.json is missing")
	}
	ck, err := trust.ReadCatalogKeys(rb.trustDir)
	if err != nil || len(ck.Panel) != 1 {
		t.Errorf("catalog-keys.json: %+v, %v", ck, err)
	}
	if len(rb.recreated) != 1 || strings.Join(rb.recreated[0], ",") != "hub,worker,admin" {
		t.Errorf("recreated %v", rb.recreated)
	}
	if !strings.Contains(rb.stdout.String(), "root version 1 -> 2") {
		t.Errorf("the version change is not shown: %q", rb.stdout.String())
	}
	if chain, err := trust.LoadChain(rb.trustDir); err != nil || len(chain) != 1 {
		t.Errorf("the chain after install: %d, %v", len(chain), err)
	}
}

// The panel operator is told before the yes that a replaced root key ends signatures: the releases kept on this host were
// signed with it. Mutations caught: the warning gone from `root install`, or printed after the question; printed for a
// rotation that keeps every root key.
func TestRootInstallWarnsWhenARootKeyStopsSigningCode(t *testing.T) {
	rb := newRootBox(t)
	_, fresh, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := trust.KeyIDHex(trust.PublicOf(rb.root[1]))
	file := rb.rotation(trust.RotateInput{Signers: []ed25519.PrivateKey{rb.root[0], rb.root[2]}, Replace: []trust.Replacement{{OldID: id, New: trust.PublicOf(fresh)}}})
	rb.stdin = "n\n"
	if c := rb.run(true, "root", "install", file); c != ExitNoConfirm {
		t.Fatalf("exit %d %s", c, rb.stderr.String())
	}
	out := rb.stdout.String()
	warn, ask := strings.Index(out, "WARNING: this root drops root key "+id+" from code signing"), strings.Index(out, "[y/N]")
	if warn < 0 || ask < warn {
		t.Errorf("the warning is at %d and the question at %d: %q", warn, ask, out)
	}
	keep := newRootBox(t)
	if c := keep.run(true, "root", "install", "--yes", keep.rotation(trust.RotateInput{})); c != 0 || strings.Contains(keep.stdout.String(), "WARNING: this root drops root key") {
		t.Errorf("a rotation that keeps every root key: exit %d, %q", c, keep.stdout.String())
	}
}

func TestRootInstallAsksAndTakesOnlyAYes(t *testing.T) {
	for _, answer := range []string{"", "\n", "n\n", "no\n", "yess\n", "ok\n"} {
		rb := newRootBox(t)
		file := rb.rotation(trust.RotateInput{})
		rb.stdin = answer
		if c := rb.run(true, "root", "install", file); c != ExitNoConfirm {
			t.Errorf("answer %q: exit %d", answer, c)
		}
		if rb.installedVersion() != 1 || len(rb.recreated) != 0 || exists(filepath.Join(rb.trustDir, trust.RootsDir)) {
			t.Errorf("answer %q changed something", answer)
		}
	}
	rb := newRootBox(t)
	file := rb.rotation(trust.RotateInput{})
	rb.stdin = "YES\n"
	if c := rb.run(true, "root", "install", file); c != 0 {
		t.Errorf("YES: exit %d %s", c, rb.stderr.String())
	}
}

func TestRootInstallWithoutTheComposeSeamSaysItIsNotDone(t *testing.T) {
	rb := newRootBox(t)
	file := rb.rotation(trust.RotateInput{})
	if c := rb.run(false, "root", "install", "--yes", file); c != ExitPartial {
		t.Fatalf("exit %d", c)
	}
	if rb.installedVersion() != 2 || !strings.Contains(rb.stdout.String(), "NOT DONE") {
		t.Errorf("the files were written and the output must say the services were not restarted: %q", rb.stdout.String())
	}
	rb2 := newRootBox(t)
	rb2.recreateErr = errors.New("compose failed")
	if c := rb2.run(true, "root", "install", "--yes", rb2.rotation(trust.RotateInput{})); c != ExitPartial {
		t.Errorf("a recreate that fails: exit %d", c)
	}
}

func TestRootInstallRefusesAndChangesNothing(t *testing.T) {
	type tc struct {
		name string
		mut  func(rb *rootBox) string
		code int
	}
	other := func() ed25519.PublicKey { _, k, _ := ed25519.GenerateKey(rand.Reader); return trust.PublicOf(k) }
	cases := []tc{
		{"a root without this host's policy key", func(rb *rootBox) string {
			return rb.rotation(trust.RotateInput{PolicyPubs: []ed25519.PublicKey{other()}})
		}, ExitFailed},
		{"a root without this host's catalog key", func(rb *rootBox) string {
			return rb.rotation(trust.RotateInput{CatalogPubs: []ed25519.PublicKey{other()}})
		}, ExitFailed},
		{"a file that is not an envelope", func(rb *rootBox) string {
			p := filepath.Join(rb.t.TempDir(), "x.json")
			_ = os.WriteFile(p, []byte("hello"), 0o644)
			return p
		}, ExitFailed},
		{"a file that is not there", func(rb *rootBox) string { return filepath.Join(rb.t.TempDir(), "nope") }, ExitFailed},
		{"a restore that is open", func(rb *rootBox) string {
			_ = os.WriteFile(rb.restore, []byte(`{"started_at":"x"}`), 0o644)
			return rb.rotation(trust.RotateInput{})
		}, ExitRestore},
		{"a rotation that skips a version", func(rb *rootBox) string {
			rot, _ := trust.Rotate(trust.RotateInput{Old: rb.current, Signers: []ed25519.PrivateKey{rb.root[0], rb.root[1]}, Now: now.Add(time.Hour)})
			next, _ := trust.Rotate(trust.RotateInput{Old: rot.Root, Signers: []ed25519.PrivateKey{rb.root[0], rb.root[1]}, Now: now.Add(time.Hour)})
			enc, _ := trust.EncodeEnvelope(next.Envelope)
			p := filepath.Join(rb.t.TempDir(), "v3.json")
			_ = os.WriteFile(p, enc, 0o644)
			return p
		}, ExitFailed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rb := newRootBox(t)
			file := c.mut(rb)
			before, _ := os.ReadFile(filepath.Join(rb.trustDir, trust.RootFile))
			if got := rb.run(true, "root", "install", "--yes", file); got != c.code {
				t.Errorf("exit %d, want %d (%s)", got, c.code, rb.stderr.String())
			}
			after, _ := os.ReadFile(filepath.Join(rb.trustDir, trust.RootFile))
			if !bytes.Equal(before, after) || exists(filepath.Join(rb.trustDir, trust.RootsDir, "2.json")) || len(rb.recreated) != 0 {
				t.Errorf("a refused install changed the host")
			}
		})
	}
}

func TestRootInstallWaitsForTheLockAndNamesItsHolder(t *testing.T) {
	rb := newRootBox(t)
	file := rb.rotation(trust.RotateInput{})
	held, err := hostlock.Acquire(context.Background(), rb.lock, "ctrlz-host bundle import", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	if got := rb.run(true, "root", "install", "--yes", file); got != ExitLockBusy || !strings.Contains(rb.stderr.String(), "ctrlz-host bundle import") {
		t.Errorf("exit %d, %q", got, rb.stderr.String())
	}
	if rb.installedVersion() != 1 {
		t.Errorf("the root changed under another command's lock")
	}
}

func TestRootInstallIsSafeToRunAgain(t *testing.T) {
	rb := newRootBox(t)
	file := rb.rotation(trust.RotateInput{})
	if c := rb.run(true, "root", "install", "--yes", file); c != 0 {
		t.Fatal(rb.stderr.String())
	}
	rb.recreated = nil
	// The same file again: a repair that restarts the services and asks nothing.
	if c := rb.run(true, "root", "install", file); c != 0 {
		t.Fatalf("second run: exit %d %s", c, rb.stderr.String())
	}
	if len(rb.recreated) != 1 || rb.installedVersion() != 2 {
		t.Errorf("recreated %v, version %d", rb.recreated, rb.installedVersion())
	}
}

func TestOfflineCommandsAreNotThisTool(t *testing.T) {
	b := newBox(t)
	for _, c := range []string{"init", "rotate", "keygen", "sign-manifest"} {
		if got := b.run(false, "root", c); got != ExitUsage || !strings.Contains(b.stderr.String(), "offline machine") {
			t.Errorf("root %s: exit %d, %q", c, got, b.stderr.String())
		}
	}
	// bundle and os are in the table now (each answers its own usage).
	if got := b.run(false, "os"); got != ExitUsage {
		t.Errorf("os: exit %d", got)
	}
	if got := b.run(false); got != ExitUsage {
		t.Errorf("no command: %d", got)
	}
}

func TestRestoreClosedIsTheConditionOfThePanelUnit(t *testing.T) {
	b := newBox(t)
	if got := b.run(false, "restore-closed"); got != ExitOK {
		t.Fatalf("no restore.json: exit %d", got)
	}
	if err := os.WriteFile(b.restore, []byte(`{"started_at":"2026-12-01T10:00:00Z"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := b.run(false, "restore-closed"); got != ExitRestore {
		t.Fatalf("an open restore: exit %d, want %d (a unit start must be skipped)", got, ExitRestore)
	}
	if err := os.WriteFile(b.restore, []byte(`{"finished_at":"2026-12-01T11:00:00Z"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := b.run(false, "restore-closed"); got != ExitOK {
		t.Fatalf("a finished restore: exit %d", got)
	}
}

func TestInstallAndFirewallRefuseWrongUseBeforeTouchingTheHost(t *testing.T) {
	b := newBox(t)
	for _, args := range [][]string{
		{"install"},
		{"install", "panel.ctrlz"},
		{"install", "--root-hash", "ab", "--profile", "huge", "panel.ctrlz"},
		{"install", "--root-hash", "ab", "panel.ctrlz"},
		{"firewall"},
		{"firewall", "show"},
	} {
		if got := b.run(false, args...); got != ExitUsage {
			t.Errorf("%v: exit %d, want usage", args, got)
		}
	}
	b.facts.Euid = 1000
	if got := b.run(false, "firewall", "apply"); got != hostcheck.CodeNotRoot {
		t.Errorf("firewall apply as a user: exit %d, want %d", got, hostcheck.CodeNotRoot)
	}
	// The real facts of this machine never reach hostops here: the refusal must be the one of hostops.Install, before it looks for root.json.
	opsAsUser := b.env(false)
	opsAsUser.Ops.Facts = func(context.Context) (hostcheck.InstallFacts, error) {
		return hostcheck.InstallFacts{Basic: b.facts}, nil
	}
	if got := Run(context.Background(), []string{"install", "--check", "--root-hash", "ab", "panel.ctrlz"}, opsAsUser); got != hostcheck.CodeNotRoot {
		t.Errorf("install --check as a user: exit %d, want %d", got, hostcheck.CodeNotRoot)
	}
}

// replaceFile writes a file the way a person replaces a read-only key file: remove, then create. WriteFile on a 0444 file
// fails for any user but root, so a test that used it would pass as root and fail on a runner.
func replaceFile(path string, data []byte, mode os.FileMode) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return os.WriteFile(path, data, mode)
}

func TestKeysTightensAnExistingSecretsDirectory(t *testing.T) {
	b := newBox(t)
	if err := os.MkdirAll(b.secrets, 0o755); err != nil {
		t.Fatal(err)
	}
	// MkdirAll leaves a directory that is there as it is, and under a umask the mode above may not even be kept.
	if err := os.Chmod(b.secrets, 0o755); err != nil {
		t.Fatal(err)
	}
	if c := b.run(false, "keys", "--out", b.out); c != 0 {
		t.Fatal(b.stderr.String())
	}
	if st, _ := os.Stat(b.secrets); st.Mode().Perm() != 0o700 {
		t.Errorf("an existing secrets directory kept mode %v beside 0444 keys", st.Mode().Perm())
	}
}

func TestKeysEndsWhileARestoreIsOpen(t *testing.T) {
	for _, args := range [][]string{{"keys", "--out", "OUT"}, {"keys", "--new", "catalog"}} {
		b := newBox(t)
		if err := os.WriteFile(b.restore, []byte(`{"started_at":"x"}`), 0o644); err != nil {
			t.Fatal(err)
		}
		for i, a := range args {
			if a == "OUT" {
				args[i] = b.out
			}
		}
		if c := b.run(false, args...); c != ExitRestore {
			t.Errorf("%v: exit %d, want %d (%s)", args, c, ExitRestore, b.stderr.String())
		}
		if exists(b.secrets) || exists(b.out) {
			t.Errorf("%v: a key or a directory was made during a restore", args)
		}
	}
}

func TestRootInstallJudgesTheGrantByThePrivateKeyNotAStalePublicFile(t *testing.T) {
	rb := newRootBox(t)
	// A stop between the two renames of `keys --new catalog` leaves the new private key beside the old public half. The root
	// names the key that signs, so it must still install.
	_, stale, _ := ed25519.GenerateKey(rand.Reader)
	stalePub, _ := trust.MarshalPublic(trust.PublicOf(stale))
	if err := replaceFile(filepath.Join(rb.secrets, "catalog_key_pub"), stalePub, 0o444); err != nil {
		t.Fatal(err)
	}
	file := rb.rotation(trust.RotateInput{})
	if c := rb.run(true, "root", "install", "--yes", file); c != 0 {
		t.Fatalf("exit %d: %s", c, rb.stderr.String())
	}
	if rb.installedVersion() != 2 {
		t.Errorf("root.json is not version 2")
	}
}

// A lock that cannot be opened is a failure and not "busy, try later": a wrapper reads 31 as the second.
func TestLockPathProblemExitsFailedNotBusy(t *testing.T) {
	b := newBox(t)
	target := filepath.Join(filepath.Dir(b.lock), "elsewhere")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, b.lock); err != nil {
		t.Skip("no symlinks here")
	}
	if got := b.run(false, "keys", "--out", b.out); got != ExitFailed || !strings.Contains(b.stderr.String(), "symbolic link") {
		t.Errorf("symlinked lock: exit %d, %q", got, b.stderr.String())
	}
	b2 := newBox(t)
	b2.lock = filepath.Join(b2.lock, "no-dir", "lock")
	if err := os.WriteFile(filepath.Dir(filepath.Dir(b2.lock)), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := b2.run(false, "keys", "--out", b2.out); got != ExitFailed {
		t.Errorf("unopenable lock: exit %d, %q", got, b2.stderr.String())
	}
}

// The pull command makes the 20 percent stop (9.5 step 5): its default reads the real disk, and a disk under the floor ends the run
// before the server is asked for anything (P7A5-r1-5).
func TestBackupPullStopsOnAFullDisk(t *testing.T) {
	dir := t.TempDir()
	keys := filepath.Join(dir, "verify.pub")
	pub := "ctrlz-catalog-pub1 " + strings.Repeat("A", 43) + "=\n"
	if err := os.WriteFile(keys, []byte(pub), 0o600); err != nil {
		t.Fatal(err)
	}
	env := Env{LockPath: filepath.Join(dir, "lock"), Backup: BackupDeps{Disk: func(string) (uint64, uint64, error) { return 10, 100, nil }}}
	code, _, errText := runCLI(t, env, "backup", "pull", "--from", "h.example", "--dir", filepath.Join(dir, "copy"), "--verify-key", keys)
	if code != ExitFailed || !strings.Contains(errText, "20 percent") {
		t.Fatalf("a full disk: %d %q", code, errText)
	}
}

// `pull --accept chain` renames the copy and `--accept recipients` rewrites its state file, so a pull that is running would undo the
// owner's accept or write into the wrong tree. Both wait for the host lock like a plain pull (P7A5-r2-4).
func TestBackupPullAcceptsTakeTheLock(t *testing.T) {
	dir := t.TempDir()
	keys := filepath.Join(dir, "verify.pub")
	if err := os.WriteFile(keys, []byte("ctrlz-catalog-pub1 "+strings.Repeat("A", 43)+"=\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(dir, "lock")
	held, err := hostlock.Acquire(context.Background(), lockPath, "a pull that is running", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	env := Env{LockPath: lockPath, LockWait: 100 * time.Millisecond}
	for _, accept := range []string{"chain", "recipients"} {
		code, _, errText := runCLI(t, env, "backup", "pull", "--from", "h.example", "--dir", filepath.Join(dir, "copy"), "--verify-key", keys, "--accept", accept)
		if code != ExitLockBusy || !strings.Contains(errText, "a pull that is running") {
			t.Errorf("--accept %s while a pull runs: %d %q", accept, code, errText)
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, "copy")); !os.IsNotExist(err) {
		t.Errorf("an accept touched the copy without the lock: %v", err)
	}
}

// An open run verifies both of its releases by the installed root: a root that drops a signer would leave it with none that verifies, so
// `root install` is refused while the run is open and names the way out of that kind of run (T407-upgrade-S3). An ended run holds nothing.
//
// Mutations: no openUpgrade check in `root install`; the check after the trust directory is written; an ended run refused too.
func TestRootInstallRefusesWhileAnUpgradeIsOpen(t *testing.T) {
	for _, c := range []struct {
		kind   opsrec.Kind
		wayOut string
	}{{opsrec.KindUpgrade, "sudo ctrlz upgrade FILE"}, {opsrec.KindRollback, "sudo ctrlz rollback"}} {
		t.Run(string(c.kind), func(t *testing.T) {
			rb := newRootBox(t)
			rb.opsDir = t.TempDir()
			file := rb.rotation(trust.RotateInput{})
			store := hostops.UpgradeStateStore{Dir: rb.opsDir}
			open := &hostops.UpgradeState{Kind: string(c.kind)}
			if err := store.Write(open); err != nil {
				t.Fatal(err)
			}
			before := read(t, filepath.Join(rb.trustDir, trust.RootFile))
			if code := rb.run(true, "root", "install", "--yes", file); code != ExitNotReady {
				t.Fatalf("exit %d: %s", code, rb.stderr.String())
			}
			for _, want := range []string{c.wayOut, "sudo ctrlz upgrade --abandon", "nothing was changed"} {
				if !strings.Contains(rb.stderr.String(), want) {
					t.Errorf("the refusal does not say %q: %q", want, rb.stderr.String())
				}
			}
			if !bytes.Equal(before, read(t, filepath.Join(rb.trustDir, trust.RootFile))) || exists(filepath.Join(rb.trustDir, trust.RootsDir, "2.json")) || len(rb.recreated) != 0 {
				t.Errorf("something was changed: recreated %v", rb.recreated)
			}
			open.Ended = true
			if err := store.Write(open); err != nil {
				t.Fatal(err)
			}
			if code := rb.run(true, "root", "install", "--yes", file); code != 0 || rb.installedVersion() != 2 {
				t.Fatalf("after the run ended: exit %d: %s", code, rb.stderr.String())
			}
		})
	}
}
