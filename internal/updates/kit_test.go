package updates_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// kit is a host for the engine: a trust directory with a root, the bundles and inbox directories, a clock that the test moves, an
// in-memory database and an engine over them. Keys 0 and 1 are the offline root keys that sign code, 2 the policy key, 3 the panel's
// catalog_key and 4 the key of catalog_offline.
type kit struct {
	t       *testing.T
	priv    []ed25519.PrivateKey
	root    *signv1.Root
	trust   string
	bundles string
	inbox   string
	keyFile string
	db      *fakeDB
	eng     *updates.Engine
	clock   *testClock
	// free is what the fake filesystem reports; total is its size.
	free, total uint64
	// tag is the tag of the next archives, "" for the default; garbage are the keys whose id is put first in the envelope with a signature
	// that does not verify.
	tag     string
	garbage []int
	// tamper, when set, changes the envelope after it is signed and before it is written (a payload edited under a good signature, a signer
	// the root does not hold): the reader must refuse what no honest maker could have produced.
	tamper func(env *signv1.Envelope)
	// lastPut is the modification time of the file put last.
	lastPut time.Time
}

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

var epoch = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

const farFuture = int64(1) << 40

func newKit(t *testing.T, mutate func(*updates.Config)) *kit {
	t.Helper()
	k := &kit{t: t, clock: &testClock{t: epoch}, free: 1 << 40, total: 1 << 41}
	var pubs []*signv1.PublicKey
	for i := 0; i < 5; i++ {
		p, pr, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pubs = append(pubs, &signv1.PublicKey{KeyId: manifest.KeyID(p), Ed25519: p})
		k.priv = append(k.priv, pr)
	}
	k.root = &signv1.Root{Version: 1, ExpiresAt: farFuture, Keys: pubs, Threshold: 2,
		RootKeyIds: [][]byte{pubs[0].KeyId, pubs[1].KeyId},
		Roles: []*signv1.RoleGrant{
			{Role: signv1.Role_ROLE_BUNDLE, KeyIds: [][]byte{pubs[0].KeyId, pubs[1].KeyId}, Threshold: 2, ExpiresAt: farFuture},
			{Role: signv1.Role_ROLE_POLICY, KeyIds: [][]byte{pubs[2].KeyId}, Threshold: 1, ExpiresAt: farFuture},
			{Role: signv1.Role_ROLE_CATALOG, KeyIds: [][]byte{pubs[3].KeyId, pubs[4].KeyId}, Threshold: 1, ExpiresAt: farFuture},
		}}
	base := t.TempDir()
	k.trust, k.bundles, k.inbox = filepath.Join(base, "trust"), filepath.Join(base, "bundles"), filepath.Join(base, "inbox")
	for _, d := range []string{k.trust, k.bundles, k.inbox} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := trust.EncodeRoot(k.root)
	if err != nil {
		t.Fatal(err)
	}
	k.write(filepath.Join(k.trust, "root.json"), raw)
	keys := trust.CatalogKeys{Panel: []string{hex.EncodeToString(pubs[3].KeyId)}, Offline: []string{hex.EncodeToString(pubs[4].KeyId)}}
	cb, err := keys.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	k.write(filepath.Join(k.trust, trust.CatalogKeysFile), cb)
	pem, err := trust.MarshalPrivate(k.priv[3])
	if err != nil {
		t.Fatal(err)
	}
	k.keyFile = filepath.Join(base, "catalog_key")
	k.write(k.keyFile, pem)
	k.db = newFakeDB(k.clock.Now)
	k.build(mutate)
	return k
}

// build makes the engine (again): a second call is a restart of the worker over the same host.
func (k *kit) build(mutate func(*updates.Config)) {
	k.t.Helper()
	cfg := updates.Config{
		DB: k.db, Log: slog.New(slog.DiscardHandler), Now: k.clock.Now, Holder: "w1",
		BundlesDir: k.bundles, InboxDir: k.inbox, TrustDir: k.trust, CatalogKeyFile: k.keyFile,
		Space: func(string) (uint64, uint64, error) { return k.free, k.total, nil },
	}
	if mutate != nil {
		mutate(&cfg)
	}
	e, err := updates.New(cfg)
	if err != nil {
		k.t.Fatal(err)
	}
	k.eng = e
}

func (k *kit) write(path string, b []byte) {
	k.t.Helper()
	if err := os.WriteFile(path, b, 0o644); err != nil {
		k.t.Fatal(err)
	}
}

// archive builds a signed bundle file. signers are indexes into priv.
func (k *kit) archive(kind signv1.Kind, version uint64, files map[string]string, signers ...int) []byte {
	k.t.Helper()
	return k.archiveAt(kind, version, k.clock.Now().Unix(), 90*86_400, files, signers...)
}

func (k *kit) archiveAt(kind signv1.Kind, version uint64, created, life int64, files map[string]string, signers ...int) []byte {
	k.t.Helper()
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	tag := "t" + string(rune('a'+version%20))
	if k.tag != "" {
		tag = k.tag
	}
	m := &signv1.Manifest{Kind: kind, Version: version, MinVersion: 1, CreatedAt: created, ExpiresAt: created + life, Tag: tag}
	for _, n := range names {
		h := sha256.Sum256([]byte(files[n]))
		m.Files = append(m.Files, &signv1.FileEntry{Path: n, Sha256: h[:], Size: uint64(len(files[n]))})
	}
	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		k.t.Fatal(err)
	}
	env := &signv1.Envelope{PayloadType: manifest.ManifestPayloadType(kind), Payload: payload}
	for _, i := range k.garbage {
		pub := k.priv[i].Public().(ed25519.PublicKey)
		env.Signatures = append(env.Signatures, &signv1.Signature{KeyId: manifest.KeyID(pub), Sig: make([]byte, ed25519.SignatureSize)})
	}
	for _, i := range signers {
		pub := k.priv[i].Public().(ed25519.PublicKey)
		env.Signatures = append(env.Signatures, &signv1.Signature{KeyId: manifest.KeyID(pub), Sig: ed25519.Sign(k.priv[i], manifest.SigningInput(env.PayloadType, env.Payload))})
	}
	if k.tamper != nil {
		k.tamper(env)
	}
	var buf bytes.Buffer
	err = manifest.WriteArchive(&buf, env, m, func(p string) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader([]byte(files[p]))), nil })
	if err != nil {
		k.t.Fatal(err)
	}
	return buf.Bytes()
}

// put writes an archive into the inbox under the name of its hash and returns that name.
func (k *kit) put(archive []byte) string {
	k.t.Helper()
	h := sha256.Sum256(archive)
	name := hex.EncodeToString(h[:]) + ".ctrlz"
	path := filepath.Join(k.inbox, name)
	k.write(path, archive)
	// The inbox reads the oldest file first, and two files written within one filesystem tick (a few milliseconds on Linux) have the same
	// mtime, which would leave the order to the hash in their names: a test that puts an old version and then a new one would see the new
	// one first and the old one rejected, one run in two. Each put gets a modification time later than the one before.
	mod := time.Now()
	if !mod.After(k.lastPut) {
		mod = k.lastPut.Add(10 * time.Millisecond)
	}
	k.lastPut = mod
	if err := os.Chtimes(path, mod, mod); err != nil {
		k.t.Fatal(err)
	}
	return name
}

func sum(archive []byte) []byte { h := sha256.Sum256(archive); return h[:] }

func (k *kit) tick() {
	k.t.Helper()
	if err := k.eng.Tick(context.Background()); err != nil {
		k.t.Fatalf("tick: %v", err)
	}
}

func (k *kit) inboxNames() []string {
	k.t.Helper()
	es, err := os.ReadDir(k.inbox)
	if err != nil {
		k.t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

func (k *kit) exists(rel string) bool {
	_, err := os.Lstat(filepath.Join(k.bundles, filepath.FromSlash(rel)))
	return err == nil
}

// stagingEmpty says nothing is left under .staging.
func (k *kit) stagingEmpty() bool {
	es, err := os.ReadDir(filepath.Join(k.bundles, ".staging"))
	return err != nil || len(es) == 0
}

// recImporter is an importer that answers what the test says and records what it was given.
type recImporter struct {
	kind   signv1.Kind
	result updates.Result
	err    error
	calls  []recCall
	rb     updates.Result
	rbn    int
	// rbErr is the error Rollback returns, and onImport runs as Import starts (a test that stops the worker there panics in it).
	rbErr    error
	onImport func()
}

type recCall struct {
	files  map[string]string
	m      *updates.Manifest
	origin updates.Origin
}

func (r *recImporter) Kind() updates.Kind { return r.kind }
func (r *recImporter) Import(_ context.Context, fsys fs.FS, m *updates.Manifest, o updates.Origin) (updates.Result, error) {
	files := map[string]string{}
	entries, _ := fs.ReadDir(fsys, ".")
	for _, e := range entries {
		b, _ := fs.ReadFile(fsys, e.Name())
		files[e.Name()] = string(b)
	}
	r.calls = append(r.calls, recCall{files: files, m: m, origin: o})
	if r.onImport != nil {
		r.onImport()
	}
	return r.result, r.err
}
func (r *recImporter) Rollback(context.Context) (updates.Result, error) {
	r.rbn++
	return r.rb, r.rbErr
}

// fakeGetter serves bodies by URL.
type fakeGetter struct {
	bodies map[string][]byte
	errs   map[string]error
	got    []string
}

func (g *fakeGetter) Get(_ context.Context, req fetch.Request, dst io.Writer) (fetch.Response, error) {
	g.got = append(g.got, req.URL)
	if err := g.errs[req.URL]; err != nil {
		return fetch.Response{}, err
	}
	b, ok := g.bodies[req.URL]
	if !ok {
		return fetch.Response{}, &fetch.Error{Code: fetch.CodeRefused, Status: 404}
	}
	if int64(len(b)) > req.MaxBytes {
		return fetch.Response{}, &fetch.Error{Code: fetch.CodeTooLarge}
	}
	_, err := dst.Write(b)
	return fetch.Response{Status: 200}, err
}
