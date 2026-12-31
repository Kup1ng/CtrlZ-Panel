//go:build linux

package hostcli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/seal"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubpki"
)

// ---- rotate hub-identity (p7-admin-ops 9.4) ----------------------------------------

// idRunner is the host: the database of dbRunner, and every audit note recorded. noteFails makes the note verb fail, as a stopped
// admin container does; recordFails does the same to the record of a run, and counts what it refused.
type idRunner struct {
	dbRunner
	notes       []string
	noteFails   bool
	recordFails bool
	refused     int
}

func (r *idRunner) RunStdin(ctx context.Context, in io.Reader, name string, args ...string) ([]byte, error) {
	if i := slices.Index(args, "audit-note"); i >= 0 {
		if r.noteFails {
			return nil, os.ErrInvalid
		}
		r.notes = append(r.notes, strings.Join(args[i:], " "))
		return nil, nil
	}
	if r.recordFails && slices.Contains(args, "ops-record") {
		r.refused++
		return nil, os.ErrInvalid
	}
	return r.dbRunner.RunStdin(ctx, in, name, args...)
}

func (r *idRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return r.RunStdin(ctx, nil, name, args...)
}

var identityFiles = []string{nodeCAKeyFile, nodeCAPEMFile, hubTLSKeyFile, zoneCAKeyFile, blockRootFile}

// idBox is a rebuilt panel server after `restore full`: the secrets of the old server are in place, the backups are set up, and the
// hub answers with the key of whatever hub_tls_key it last started with.
type idBox struct {
	t            *testing.T
	env          Env
	run          *idRunner
	ids          string
	recreated    []string
	recreateErr  error
	notesAtStart int
	hubKey       []byte // hub_tls_key as the running hub loaded it
	stuck        bool   // the hub does not load the new key
	sleeps       int
}

func newIDBox(t *testing.T) *idBox {
	t.Helper()
	e, _ := restoreEnv(t)
	root := filepath.Dir(e.Backup.Paths.Ops)
	b := &idBox{t: t, run: &idRunner{}}
	e.SecretsDir = filepath.Join(root, "secrets")
	e.Backup.Paths.SecretsDir = e.SecretsDir
	e.Backup.Run = b.run
	e.Backup.CreatePullAccount = func(context.Context) (int, error) { return -1, nil }
	e.Backup.PullGroup = e.Backup.CreatePullAccount
	if err := os.MkdirAll(e.SecretsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	old, err := hubpki.NewTrustKeys(rand.Reader, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		nodeCAKeyFile: old.NodeCAKey.Reveal(), nodeCAPEMFile: old.NodeCAPEM, hubTLSKeyFile: old.HubTLSKey.Reveal(),
		zoneCAKeyFile: old.ZoneCAKey.Reveal(), blockRootFile: old.BlockRoot.Reveal(),
	} {
		if err := os.WriteFile(filepath.Join(e.SecretsDir, name), data, 0o444); err != nil {
			t.Fatal(err)
		}
	}
	b.hubKey = slices.Clone(old.HubTLSKey.Reveal())
	keys := filepath.Join(root, "keys")
	if _, err := backup.Keygen(keys, nil); err != nil {
		t.Fatal(err)
	}
	b.ids = filepath.Join(keys, "identity-1.txt")
	if code, _, errText := runCLI(t, e, "backup", "init", "--recipients", filepath.Join(keys, "recipients.txt")); code != ExitOK {
		t.Fatalf("backup init: %d %q", code, errText)
	}
	b.run.notes = nil
	e.Recreate = func(_ context.Context, services []string) error {
		b.recreated = append(b.recreated, strings.Join(services, ","))
		b.notesAtStart = len(b.run.notes)
		if b.recreateErr == nil && !b.stuck {
			b.hubKey = b.secret(hubTLSKeyFile)
		}
		return b.recreateErr
	}
	e.HubSPKI = func(context.Context) ([]byte, error) {
		k, err := hubpki.ParseKey(b.hubKey)
		if err != nil {
			return nil, err
		}
		return hubpki.SPKISHA256(&k.PublicKey)
	}
	e.Sleep = func(time.Duration) { b.sleeps++ }
	b.env = e
	return b
}

func (b *idBox) secret(name string) []byte { return read(b.t, filepath.Join(b.env.SecretsDir, name)) }

func (b *idBox) keys() map[string][]byte {
	out := map[string][]byte{}
	for _, n := range identityFiles {
		out[n] = b.secret(n)
	}
	return out
}

// newestSecrets is what a restore would put back: the newest secrets object of the chain, opened with the owner's identity.
func (b *idBox) newestSecrets(name string) []byte {
	b.t.Helper()
	signer, err := catalog.ParseSigner(read(b.t, b.env.Backup.Paths.SignKeyFile()))
	if err != nil {
		b.t.Fatal(err)
	}
	files, err := catalog.ReadFiles(b.env.Backup.Paths.Repo)
	if err != nil {
		b.t.Fatal(err)
	}
	chain, err := catalog.Verify(files, []ed25519.PublicKey{signer.Public()}, nil)
	if err != nil {
		b.t.Fatal(err)
	}
	f, err := os.Open(b.ids)
	if err != nil {
		b.t.Fatal(err)
	}
	defer f.Close()
	ids, err := seal.ParseIdentities(f)
	if err != nil {
		b.t.Fatal(err)
	}
	set, _, err := backup.OpenNewestSecrets(b.env.Backup.Paths.Repo, ids, chain.Lines)
	if err != nil {
		b.t.Fatal(err)
	}
	defer set.Wipe()
	return slices.Clone(set.Entries["secrets/"+name].Reveal())
}

// Every key is new, the note comes before anything changes, the hub alone is restarted, the newest secrets set holds the new keys,
// and the operator is told what the nodes and the devices need. Mutations: a key is left as the restore placed it; the note comes
// after the change or not at all; no secrets set is taken, so the next restore brings the old keys back.
func TestRotateHubIdentityReplacesEveryTrustKey(t *testing.T) {
	b := newIDBox(t)
	before := b.keys()
	code, out, errText := runCLI(t, b.env, "rotate", "hub-identity", "--yes")
	if code != ExitOK {
		t.Fatalf("exit %d: %q %q", code, out, errText)
	}
	after := b.keys()
	for _, n := range identityFiles {
		if bytes.Equal(before[n], after[n]) {
			t.Errorf("%s was not replaced", n)
		}
		if st, err := os.Stat(filepath.Join(b.env.SecretsDir, n)); err != nil || st.Mode().Perm() != 0o444 {
			t.Errorf("%s: mode %v %v; the hub reads it as its own user", n, st.Mode().Perm(), err)
		}
		if got := b.newestSecrets(n); !bytes.Equal(got, after[n]) {
			t.Errorf("the newest secrets set holds another %s: a restore would bring the old key back", n)
		}
	}
	if _, err := hubpki.LoadNodeCA(after[nodeCAKeyFile], after[nodeCAPEMFile], b.env.Now()); err != nil {
		t.Errorf("the hub could not load the new node CA: %v", err)
	}
	if b.notesAtStart != 1 || len(b.run.notes) != 1 || b.run.notes[0] != "audit-note key.hub_identity_rotated" {
		t.Errorf("notes %q, %d before the restart", b.run.notes, b.notesAtStart)
	}
	if !slices.Equal(b.recreated, []string{"hub"}) {
		t.Errorf("recreated %v; only the hub holds these keys", b.recreated)
	}
	// The old nodes are revoked and the public certificates come first of the other secrets; a list without them leaves the thief's keys trusted.
	for _, want := range []string{"sudo systemctl disable --now ctrlz-agent", "enrol", "private root", "block page root", "sudo systemctl restart chrony", "revoke every old node", "reason The key was stolen", "Change them on the exit servers"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output does not say %q: %s", want, out)
		}
	}
	if strings.Contains(out+errText, "PRIVATE") {
		t.Errorf("a key reached the terminal")
	}
}

// A hub that still shows a key of before is not a good end. Mutations: the command ends well without asking the hub; it takes any
// answer of the hub for the new key.
func TestRotateHubIdentityIsNotDoneWhileTheHubShowsTheOldKey(t *testing.T) {
	b := newIDBox(t)
	b.stuck = true
	code, out, errText := runCLI(t, b.env, "rotate", "hub-identity", "--yes")
	if code != ExitPartial || !strings.Contains(errText, "does not show its new key") {
		t.Fatalf("exit %d: %q %q", code, out, errText)
	}
	if b.sleeps != hubShowTries-1 {
		t.Errorf("%d pauses, want %d: the hub is given time to start", b.sleeps, hubShowTries-1)
	}
	if strings.Contains(out, "what a person must do now") {
		t.Errorf("the steps of a finished run were printed: %s", out)
	}
	// Running it again finishes: a new set, and the hub that now loads it.
	b.stuck = false
	if code, out, errText := runCLI(t, b.env, "rotate", "hub-identity", "--yes"); code != ExitOK {
		t.Fatalf("second run: %d %q %q", code, out, errText)
	}
}

func TestRotateHubIdentityChangesNothing(t *testing.T) {
	for _, c := range []struct {
		name  string
		arm   func(b *idBox)
		args  []string
		stdin string
		code  int
		says  string
	}{
		// Mutation: the confirm is skipped, and a stray command throws every node off the panel.
		{name: "answered no", stdin: "n\n", code: ExitNoConfirm, says: "not changed"},
		// Mutation: the keys are replaced although no row says so.
		{name: "no audit note", arm: func(b *idBox) { b.run.noteFails = true }, args: []string{"--yes"}, code: ExitFailed, says: "nothing was changed"},
		// Mutation: the keys are replaced on a tool that cannot restart the hub, which then runs the old ones until a reboot.
		{name: "no way to restart", arm: func(b *idBox) { b.env.Recreate = nil }, args: []string{"--yes"}, code: ExitFailed, says: "nothing was changed"},
		// Mutation: the command runs while a restore is putting keys in place, which overwrites the new ones.
		{name: "a restore is open", arm: func(b *idBox) {
			if err := os.WriteFile(b.env.RestorePath, []byte(`{"version":1,"started_at":"2026-12-01T10:00:00Z"}`), 0o600); err != nil {
				b.t.Fatal(err)
			}
		}, args: []string{"--yes"}, code: ExitRestore, says: "restore"},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newIDBox(t)
			if c.arm != nil {
				c.arm(b)
			}
			before := b.keys()
			b.env.Stdin = strings.NewReader(c.stdin)
			code, out, errText := runCLI(t, b.env, append([]string{"rotate", "hub-identity"}, c.args...)...)
			if code != c.code || !strings.Contains(out+errText, c.says) {
				t.Fatalf("exit %d: %q %q", code, out, errText)
			}
			for n, v := range b.keys() {
				if !bytes.Equal(v, before[n]) {
					t.Errorf("%s changed", n)
				}
			}
			if len(b.recreated) != 0 {
				t.Errorf("recreated %v", b.recreated)
			}
		})
	}
}

// The set is written but the record of the run cannot be sent, as with an admin container that stopped after the note: the record waits
// in pending/ and the run ends well. Mutation: the error of the record is taken for the error of the set, and the operator is told
// that a restore would bring the old keys back.
func TestRotateHubIdentityDoesNotBlameTheBackupForARecordThatWaits(t *testing.T) {
	b := newIDBox(t)
	b.run.recordFails = true
	code, out, errText := runCLI(t, b.env, "rotate", "hub-identity", "--yes")
	if code != ExitOK || strings.Contains(out, "still holds the old keys") {
		t.Fatalf("exit %d: %q %q", code, out, errText)
	}
	if b.run.refused == 0 {
		t.Fatal("no record was sent, so the case was not made")
	}
	if got := b.newestSecrets(hubTLSKeyFile); !bytes.Equal(got, b.secret(hubTLSKeyFile)) {
		t.Error("the newest secrets set holds another hub key")
	}
}

// The keys are replaced but no secrets set can be written: a restore would bring the old keys back, so the run does not end well.
// Mutation: the error of the secrets step is dropped.
func TestRotateHubIdentitySaysWhenTheBackupStillHoldsTheOldKeys(t *testing.T) {
	b := newIDBox(t)
	if err := os.Remove(b.env.Backup.Paths.RecipientsFile()); err != nil {
		t.Fatal(err)
	}
	code, out, errText := runCLI(t, b.env, "rotate", "hub-identity", "--yes")
	if code != ExitPartial || !strings.Contains(out, "still holds the old keys") {
		t.Fatalf("exit %d: %q %q", code, out, errText)
	}
}
