package backup

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/seal"
)

type mutexLock struct{ mu sync.Mutex }

func (m *mutexLock) Lock(context.Context) (func(), error) {
	m.mu.Lock()
	return m.mu.Unlock, nil
}

// fakePG answers the few statements of a base line and writes the three files of a base into the staging directory.
type fakePG struct {
	t      *testing.T
	paths  Paths
	sys    string
	down   bool
	extra  string // an extra file to leave in the staging directory
	manSys string // the System-Identifier the manifest names, when it differs
	size   string // the cluster size pg_database_size answers
	// audit is the audit_log of the fake: id to entry hash. head answers the head statement as seq, id, hash.
	audit map[int64]string
	head  []string
	calls int
	// timeline is what pg_control_checkpoint answers ("" is 1) and restoreRows the params of the system.restore rows, for `backup init --new`.
	timeline    string
	restoreRows []string
}

func (f *fakePG) Query(_ context.Context, sql string) ([][]string, error) {
	f.calls++
	if f.down {
		return nil, fmt.Errorf("postgres is down")
	}
	switch {
	case strings.Contains(sql, "system_identifier"):
		return [][]string{{f.sys}}, nil
	case strings.Contains(sql, "pg_control_checkpoint"):
		if f.timeline == "" {
			return [][]string{{"1"}}, nil
		}
		return [][]string{{f.timeline}}, nil
	case strings.Contains(sql, "system.restore"):
		var rows [][]string
		for _, r := range f.restoreRows {
			rows = append(rows, []string{r})
		}
		return rows, nil
	case strings.Contains(sql, "max(seq)"):
		if f.head == nil {
			return [][]string{{"7", "0", ""}}, nil
		}
		return [][]string{f.head}, nil
	case strings.Contains(sql, "pg_database_size"):
		if f.size == "" {
			return [][]string{{"1000000000"}}, nil
		}
		return [][]string{{f.size}}, nil
	case strings.Contains(sql, "server_version"):
		return [][]string{{"18.7 (Debian 18.7-1)"}}, nil
	case strings.Contains(sql, "schema_migrations"):
		return [][]string{{"138"}}, nil
	case strings.Contains(sql, "count(*)"):
		return [][]string{{"1", "3", "5", "6", "70"}}, nil
	}
	f.t.Fatalf("unexpected statement: %s", sql)
	return nil, nil
}

func (f *fakePG) BaseBackup(_ context.Context, name string) error {
	dir := filepath.Join(f.paths.Staging, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	sys := f.sys
	if f.manSys != "" {
		sys = f.manSys
	}
	man, _ := json.Marshal(map[string]any{
		"PostgreSQL-Backup-Manifest-Version": 2, "System-Identifier": json.Number(sys),
		"WAL-Ranges": []map[string]any{{"Timeline": 1, "Start-LSN": "0/3000028", "End-LSN": "0/3000100"}},
	})
	files := map[string][]byte{"base.tar": bytes.Repeat([]byte("base"), 5000), "pg_wal.tar": []byte("wal"), "backup_manifest": man}
	if f.extra != "" {
		files[f.extra] = []byte("x")
	}
	for n, b := range files {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o600); err != nil {
			return err
		}
	}
	return nil
}

type rig struct {
	t      *testing.T
	env    *Env
	pg     *fakePG
	now    time.Time
	ids    []age.Identity
	keys   []ed25519.PublicKey
	recips []byte
}

const testSys = "7512345678901234567"

// newRig makes a repository the way `backup init` does, in temporary directories, with the two identities of 9.3.
func newRig(t *testing.T) *rig { return newRig2(t, true) }

// newRig2 is newRig with the choice of running init: the tests of init itself start from a repository that has not been made.
func newRig2(t *testing.T, doInit bool) *rig {
	t.Helper()
	root := t.TempDir()
	p := Paths{
		Repo: filepath.Join(root, "repo"), Ops: filepath.Join(root, "ops"), Conf: filepath.Join(root, "conf"),
		WALArchive: filepath.Join(root, "walarchive"), Staging: filepath.Join(root, "staging"),
	}
	for _, d := range []string{p.WALArchive, p.Staging} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	r := &rig{t: t, now: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)}
	r.pg = &fakePG{t: t, paths: p, sys: testSys}
	r.env = &Env{Paths: p, Now: func() time.Time { return r.now }, PG: r.pg, Lock: &mutexLock{}, Release: func() string { return "1.0.0" }}
	// Keygen refuses nothing here: the temporary directory holds no Compose file.
	dir := filepath.Join(root, "keys")
	if _, err := Keygen(dir, []string{filepath.Join(root, "no-such-compose.env")}); err != nil {
		t.Fatal(err)
	}
	r.recips, _ = os.ReadFile(filepath.Join(dir, "recipients.txt"))
	for _, n := range []string{"identity-1.txt", "identity-2.txt"} {
		f, _ := os.Open(filepath.Join(dir, n))
		ids, err := seal.ParseIdentities(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		r.ids = append(r.ids, ids...)
	}
	if !doInit {
		return r
	}
	res, err := r.env.Init(context.Background(), r.recips, -1)
	if err != nil {
		t.Fatal(err)
	}
	r.keys, err = catalog.ParseVerifyKeys([]byte(res.VerifyPub))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *rig) queue(name, content string) {
	r.t.Helper()
	if err := os.WriteFile(filepath.Join(r.env.Paths.WALArchive, name), []byte(content), 0o640); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) lines() []catalog.Line {
	r.t.Helper()
	files, err := catalog.ReadFiles(r.env.Paths.Repo)
	if err != nil {
		r.t.Fatal(err)
	}
	var out []catalog.Line
	for _, f := range files {
		for _, text := range bytes.Split(f, []byte{'\n'}) {
			if len(text) == 0 {
				continue
			}
			l, err := catalog.ParseLine(text)
			if err != nil {
				r.t.Fatal(err)
			}
			out = append(out, l)
		}
	}
	return out
}

func (r *rig) verify() VerifyReport {
	r.t.Helper()
	rep, err := r.env.Verify(context.Background(), r.keys, nil, true)
	if err != nil {
		r.t.Fatal(err)
	}
	return rep
}

// open decrypts an object of the repository with the first identity.
func (r *rig) open(rel string) []byte {
	r.t.Helper()
	f, err := os.Open(filepath.Join(r.env.Paths.Repo, filepath.FromSlash(rel)))
	if err != nil {
		r.t.Fatal(err)
	}
	defer f.Close()
	var out bytes.Buffer
	if _, err := seal.Open(&out, f, r.ids[:1], 1<<30); err != nil {
		r.t.Fatal(err)
	}
	return out.Bytes()
}

func untar(t *testing.T, b []byte) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	tr := tar.NewReader(bytes.NewReader(b))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		out[h.Name], _ = io.ReadAll(tr)
	}
}

func testCtx() context.Context { return context.Background() }

// catalogPubOf is the verify.pub text of the signing key file's content.
func catalogPubOf(t *testing.T, signKey []byte) string {
	t.Helper()
	s, err := catalog.ParseSigner(signKey)
	if err != nil {
		t.Fatal(err)
	}
	return s.PublicText()
}

func (f *fakePG) AuditHash(_ context.Context, id int64) (string, bool, error) {
	f.calls++
	if f.down {
		return "", false, fmt.Errorf("postgres is down")
	}
	h, ok := f.audit[id]
	return h, ok, nil
}
