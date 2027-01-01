package adminapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// T-348 (bundle upload and update status, the route halves), p6-ops 6.2, 10.1 and 10.2. The route tests of this package run on a fake store, and the
// engine's tests in internal/app write the upload row and the inbox file by hand, so nothing ran the admin's real routes into the worker's real engine.
// Here the admin API is the real handler on the real admin store, the engine is the worker's on the same database, and they share one inbox directory:
// a bundle goes through POST /bundle-uploads, PUT of its chunk and :finish, the engine takes a beat, and what the admin's routes read back is what the
// worker wrote.

// opsWorld is a host the engine can read: a root of trust, the catalog keys, a signing key of catalog_offline and the three directories.
type opsWorld struct {
	trust, bundles, inbox, key string
	offline                    ed25519.PrivateKey
}

func newOpsWorld(t *testing.T, inbox string) opsWorld {
	t.Helper()
	base := t.TempDir()
	w := opsWorld{trust: filepath.Join(base, "trust"), bundles: filepath.Join(base, "bundles"), inbox: inbox, key: filepath.Join(base, "catalog_key")}
	for _, d := range []string{w.trust, w.bundles} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var pubs []*signv1.PublicKey
	var priv []ed25519.PrivateKey
	for i := 0; i < 5; i++ {
		p, pr, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pubs = append(pubs, &signv1.PublicKey{KeyId: manifest.KeyID(p), Ed25519: p})
		priv = append(priv, pr)
	}
	far := time.Now().Add(10 * 365 * 24 * time.Hour).Unix()
	root := &signv1.Root{Version: 1, ExpiresAt: far, Keys: pubs, Threshold: 2,
		RootKeyIds: [][]byte{pubs[0].KeyId, pubs[1].KeyId},
		Roles: []*signv1.RoleGrant{
			{Role: signv1.Role_ROLE_BUNDLE, KeyIds: [][]byte{pubs[0].KeyId, pubs[1].KeyId}, Threshold: 2, ExpiresAt: far},
			{Role: signv1.Role_ROLE_POLICY, KeyIds: [][]byte{pubs[2].KeyId}, Threshold: 1, ExpiresAt: far},
			{Role: signv1.Role_ROLE_CATALOG, KeyIds: [][]byte{pubs[3].KeyId, pubs[4].KeyId}, Threshold: 1, ExpiresAt: far},
		}}
	raw, err := trust.EncodeRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	keys := trust.CatalogKeys{Panel: []string{hex.EncodeToString(pubs[3].KeyId)}, Offline: []string{hex.EncodeToString(pubs[4].KeyId)}}
	kb, err := keys.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	pem, err := trust.MarshalPrivate(priv[3])
	if err != nil {
		t.Fatal(err)
	}
	for path, b := range map[string][]byte{filepath.Join(w.trust, "root.json"): raw, filepath.Join(w.trust, trust.CatalogKeysFile): kb, w.key: pem} {
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w.offline = priv[4]
	return w
}

// bundle packs a filters bundle with one file, sources.json, signed by catalog_offline. The version is a minute number `at` from an hour ago, so the
// files of one test have rising versions that are in the past and never in the future.
func (w opsWorld) bundle(t *testing.T, at int, sources string) (file []byte, version uint64) {
	t.Helper()
	version = manifest.VersionNumber(time.Now().Add(-time.Hour + time.Duration(at)*time.Minute).Unix())
	body := []byte(sources)
	sum := sha256.Sum256(body)
	created := time.Now().Unix()
	m := &signv1.Manifest{Kind: signv1.Kind_KIND_FILTERS, Version: version, MinVersion: 1, CreatedAt: created, ExpiresAt: created + 90*86_400, Tag: "route",
		Files: []*signv1.FileEntry{{Path: "sources.json", Sha256: sum[:], Size: uint64(len(body))}}}
	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	env := &signv1.Envelope{PayloadType: manifest.ManifestPayloadType(signv1.Kind_KIND_FILTERS), Payload: payload}
	pub := w.offline.Public().(ed25519.PublicKey)
	env.Signatures = append(env.Signatures, &signv1.Signature{KeyId: manifest.KeyID(pub), Sig: ed25519.Sign(w.offline, manifest.SigningInput(env.PayloadType, env.Payload))})
	var buf bytes.Buffer
	if err := manifest.WriteArchive(&buf, env, m, func(string) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), version
}

// routeImporter stands for the catalogue importer, whose own behaviour is tested elsewhere: it activates a directory whose sources.json is JSON and
// refuses any other as bad_file, which is the first guard of the real one.
type routeImporter struct{ calls int }

func (i *routeImporter) Kind() updates.Kind { return signv1.Kind_KIND_FILTERS }
func (i *routeImporter) Import(_ context.Context, files fs.FS, m *updates.Manifest, _ updates.Origin) (updates.Result, error) {
	i.calls++
	b, err := fs.ReadFile(files, "sources.json")
	if err != nil || !json.Valid(b) {
		return updates.Failed(updates.CodeBadFile), nil
	}
	return updates.Activated(m.GetVersion()), nil
}
func (i *routeImporter) Rollback(context.Context) (updates.Result, error) {
	return updates.Failed(updates.CodeImportFailed), nil
}

// The upload of a file from the admin's browser to the state the admin's pages read after the worker's beat. A good filters bundle is taken and
// becomes the class's active version; three bundles whose directory the importer refuses end as failed uploads with the importer's code, count three
// failures on the class (and keep the active version), and raise one update_failed alert at the third. What GET /bundle-uploads and GET /updates
// answer is what the worker wrote, read through the admin's role and the route's own mapping.
//
// Mutations that fail it: a :finish that commits `received` under another name or state, or renames the file to a name the worker refuses (the file
// stays in the inbox or the row stays received); an upload view that does not carry the row's state or error_code; an updates view that maps the
// class row's columns wrongly (state, failures, last_error, active_version); a worker that does not answer the upload row.
func TestAnAdminUploadReachesTheWorkerAndTheAdminReadsItsAnswer(t *testing.T) {
	r := newRig(t)
	inbox := t.TempDir()
	r.h = r.handler(t, func(d *Deps) { d.InboxDir = inbox })
	b, _ := r.admin(t)
	w := newOpsWorld(t, inbox)
	imp := &routeImporter{}
	e, err := updates.New(updates.Config{
		DB: updates.PG{S: r.env.Worker(t)}, Log: slog.New(slog.DiscardHandler), Holder: "w1",
		BundlesDir: w.bundles, InboxDir: w.inbox, TrustDir: w.trust, CatalogKeyFile: w.key, Importers: []updates.Importer{imp},
	})
	if err != nil {
		t.Fatal(err)
	}

	// upload sends the file through the three routes, lets the worker take one beat and returns what the admin's GET /bundle-uploads says.
	upload := func(file []byte) gen.BundleUploadView {
		t.Helper()
		sum := sha256.Sum256(file)
		var c struct {
			ID string `json:"id"`
		}
		b.post("/bundle-uploads", map[string]any{"size_bytes": len(file), "sha256": hex.EncodeToString(sum[:])}).want(201, "").json(&c)
		b.call("PUT", "/bundle-uploads/"+c.ID+"/chunks/0", file, map[string]string{"Content-Type": "application/octet-stream"}).want(200, "")
		var fin gen.BundleUploadView
		b.post("/bundle-uploads/"+c.ID+":finish", nil).want(202, "").json(&fin)
		if fin.State != "received" {
			t.Fatalf("after :finish the upload is %q, want received", fin.State)
		}
		if _, err := os.Stat(filepath.Join(inbox, hex.EncodeToString(sum[:])+".ctrlz")); err != nil {
			t.Fatalf("the finished file has not the name the worker looks for: %v", err)
		}
		if err := e.Tick(r.env.Ctx); err != nil {
			t.Fatalf("tick: %v", err)
		}
		if left, err := os.ReadDir(inbox); err != nil || len(left) != 0 {
			t.Fatalf("the inbox holds %d entries after the beat (%v), want none", len(left), err)
		}
		var v gen.BundleUploadView
		b.get("/bundle-uploads").want(200, "").json(&v)
		return v
	}
	filters := func() gen.UpdateRow {
		t.Helper()
		var v gen.UpdatesView
		b.get("/updates").want(200, "").json(&v)
		for _, it := range v.Items {
			if it.Class == "filters" {
				return it
			}
		}
		t.Fatalf("GET /updates has no filters row: %+v", v.Items)
		return gen.UpdateRow{}
	}

	good, v1 := w.bundle(t, 0, `{"version":1,"class":"filters","sources":[]}`)
	if got := upload(good); got.State != "taken" || got.ErrorCode != nil {
		t.Fatalf("the good bundle: upload view %+v, want taken", got)
	}
	var origin, signer, state string
	r.env.Scan(t, `SELECT origin, signer, state FROM ctrlz.bundles WHERE kind = 'filters' AND version = $1`, []any{int64(v1)}, &origin, &signer, &state)
	if origin != "upload" || signer != "offline" || state != "active" {
		t.Fatalf("the file's row: origin %q signer %q state %q, want upload, offline, active", origin, signer, state)
	}
	row := filters()
	if row.State != "ok" || row.Failures != 0 || row.LastError != nil || row.ActiveVersion == nil || *row.ActiveVersion != int64(v1) {
		t.Fatalf("GET /updates after the good bundle: %+v, want ok with version %d active", row, v1)
	}

	openAlerts := func() int {
		return r.count(t, `SELECT count(*) FROM ctrlz.alerts WHERE kind = 'update_failed' AND params ->> 'key' = 'filters' AND resolved_at IS NULL`)
	}
	for i := 1; i <= 3; i++ {
		bad, _ := w.bundle(t, i, fmt.Sprintf("this is not json %d", i))
		got := upload(bad)
		if got.State != "failed" || got.ErrorCode == nil || *got.ErrorCode != "bad_file" {
			t.Fatalf("refused bundle %d: upload view %+v, want failed with bad_file", i, got)
		}
		row := filters()
		if row.State != "failing" || row.Failures != i || row.LastError == nil || *row.LastError != "bad_file" || row.ActiveVersion == nil || *row.ActiveVersion != int64(v1) {
			t.Fatalf("GET /updates after refusal %d: %+v, want failing with %d failures, bad_file and version %d still active", i, row, i, v1)
		}
		want := 0
		if i == 3 {
			want = 1
		}
		if n := openAlerts(); n != want {
			t.Fatalf("after refusal %d: %d open update_failed alerts for filters, want %d", i, n, want)
		}
	}
	if imp.calls != 4 {
		t.Errorf("the importer saw %d files, want the good one and the three refused", imp.calls)
	}
	// The active row did not move.
	r.env.Scan(t, `SELECT state FROM ctrlz.bundles WHERE kind = 'filters' AND version = $1`, []any{int64(v1)}, &state)
	if state != "active" {
		t.Errorf("the active bundle row is %q after three refusals", state)
	}
}
