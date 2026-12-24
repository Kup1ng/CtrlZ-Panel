package updates_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
	"google.golang.org/protobuf/proto"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// inboxKit is a filters class with one version imported from a file, and no online source, so only the inbox moves it.
func inboxKit(t *testing.T) (k *kit, imp *recImporter, before activeFilters) {
	t.Helper()
	const version = 202612041200
	imp = &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Activated(version)}
	k = newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	k.put(k.archive(signv1.Kind_KIND_FILTERS, version, map[string]string{"sources.json": `{"v":1}`}, 4))
	k.tick()
	if st := k.db.class("filters"); st.Failures != 0 || st.ActiveVersion == nil || *st.ActiveVersion != version {
		t.Fatalf("the first file did not become active: %+v", st)
	}
	return k, imp, readActive(t, k, version)
}

// T-361 (g), p6-ops 6.2 items 3 and 5, 6.6: an offline file that is refused after a version is active leaves that version alone. Three ways of
// refusal: the importer answers failed(bad_file), the manifest is expired, the version is below the active one. Each: the row of the active
// version, its files and the class's active_version are as they were, the refused file leaves the inbox, the class counts the failure with its
// code; the second failure 25 hours after the first raises exactly one update_failed, a third adds no second, and a good file closes it.
// Mutations that fail it: a refusal that clears the active row or removes its directory; a class row that is not written for a refused file; an
// alert that is raised twice or not at the 24-hour arm; a refused file that is left in the inbox; an expired or lower file that reaches the
// importer; a refused version whose directory stays in the tree.
func TestARefusedOfflineFileKeepsTheActiveVersionAndAlertsOnce(t *testing.T) {
	const v1 = 202612041200
	for _, c := range []struct {
		name string
		want updates.Code
		// make builds the n-th refused file; it is called after the clock moved, so a file made then is fresh.
		make func(k *kit, imp *recImporter, n int) []byte
		// imports is how many of the refused files the importer must see (only the one it refuses itself).
		imports int
	}{
		{"importer says bad_file", updates.CodeBadFile, func(k *kit, imp *recImporter, n int) []byte {
			imp.result = updates.Failed(updates.CodeBadFile)
			return k.archive(signv1.Kind_KIND_FILTERS, 202612050000+uint64(n), map[string]string{"sources.json": fmt.Sprintf(`{"n":%d}`, n)}, 4)
		}, 3},
		{"expired", updates.CodeNotFresh, func(k *kit, _ *recImporter, n int) []byte {
			return k.archiveAt(signv1.Kind_KIND_FILTERS, 202612050000+uint64(n), k.clock.Now().Unix()-100*86_400, 90*86_400,
				map[string]string{"sources.json": fmt.Sprintf(`{"n":%d}`, n)}, 4)
		}, 0},
		{"lower version", updates.CodeNotFresh, func(k *kit, _ *recImporter, n int) []byte {
			return k.archive(signv1.Kind_KIND_FILTERS, 202612030000+uint64(n), map[string]string{"sources.json": fmt.Sprintf(`{"n":%d}`, n)}, 4)
		}, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			k, imp, before := inboxKit(t)
			calls := len(imp.calls)
			refuse := func(n int) {
				t.Helper()
				name := k.put(c.make(k, imp, n))
				k.tick()
				for _, in := range k.inboxNames() {
					if in == name {
						t.Fatalf("refusal %d: the refused file stays in the inbox", n)
					}
				}
				st := k.db.class("filters")
				if st.Failures != n || st.LastError != string(c.want) || st.State != "failing" {
					t.Fatalf("refusal %d: class row %+v, want %d failures with %s", n, st, n, c.want)
				}
				before.same(t, fmt.Sprintf("refusal %d", n), readActive(t, k, v1), v1)
				if len(imp.calls) != calls+min(n, c.imports) {
					t.Fatalf("refusal %d: the importer ran %d times, want %d", n, len(imp.calls)-calls, min(n, c.imports))
				}
				if !k.stagingEmpty() {
					t.Fatalf("refusal %d: staging left behind", n)
				}
				// Whoever refused it, the file leaves nothing behind: the kind's directory holds the active version and nothing else.
				es, err := os.ReadDir(filepath.Join(k.bundles, "filters"))
				if err != nil || len(es) != 1 || es[0].Name() != "202612041200" {
					t.Fatalf("refusal %d: the kind's directory holds %v (%v), want only the active version", n, es, err)
				}
			}
			refuse(1)
			if n := len(k.db.openAlerts("update_failed")); n != 0 {
				t.Fatalf("%d alerts after one refusal, want none", n)
			}
			// A refused file leaves no row that could become active: a failed row (the importer's no) is not activatable, an expired or lower
			// file has no row at all.
			for _, b := range k.db.bundlesOf("filters") {
				if b.Version != v1 && b.State != "failed" {
					t.Fatalf("a refused file left a row that is %q: %+v", b.State, b)
				}
			}
			if c.imports == 0 && len(k.db.bundlesOf("filters")) != 1 {
				t.Fatalf("a file refused before the importer left rows: %+v", k.db.bundlesOf("filters"))
			}
			k.clock.Add(25 * time.Hour)
			refuse(2)
			if al := k.db.openAlerts("update_failed"); len(al) != 1 || al[0].Key != "filters" {
				t.Fatalf("alerts %+v at 25 hours, want exactly one for filters", al)
			}
			refuse(3)
			if n := len(k.db.openAlerts("update_failed")); n != 1 {
				t.Fatalf("%d alerts after a third refusal, want still one", n)
			}
			// A good file ends the streak and the alert (its version is within the day ahead that CheckManifestFresh allows).
			imp.result = updates.Activated(202612060000)
			k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612060000, map[string]string{"sources.json": `{"v":2}`}, 4))
			k.tick()
			if st := k.db.class("filters"); st.Failures != 0 || st.LastError != "" || st.State != "ok" {
				t.Fatalf("after a good file %+v", st)
			}
			if n := len(k.db.openAlerts("update_failed")); n != 0 {
				t.Fatalf("%d alerts stay open after a good file", n)
			}
		})
	}
}

// treeOf lists every entry under root with its size, so a test can say that a refused file changed nothing anywhere in the served tree, not
// only in the one directory it expected to be touched.
func treeOf(t *testing.T, root string) map[string]int64 {
	t.Helper()
	out := map[string]int64{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if d.IsDir() {
			out[filepath.ToSlash(rel)+"/"] = 0
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		out[filepath.ToSlash(rel)] = info.Size()
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// T-361 (h), p6-ops 6.2 as built item 2 and 11.4: a file whose signature fails names no class, because the archive reader proves the signature
// before it reads the kind. After an active version the previous one stays, the upload row says `failed` with `signature`, the class rows do
// not move at all and no alert of any kind is raised, however many of them come over more than a day.
//
// The file is KIND_FILTERS, a catalog kind: the catalog grant of the kit holds keys 3 (the panel's) and 4 (the offline key) and threshold 1,
// and the file that made v1 active carries a valid key-4 signature, so each case below differs from an accepted file in its signature only.
// The cases are what a forger has: keys outside the catalog grant (the bundle keys 0 and 1, the policy key 2), a granted key's id with a
// signature that does not verify (4, and 3), a signer the root does not hold, and a real key-4 signature that was lifted onto a payload that
// was changed after signing.
//
// Mutations that fail it: a signature refusal that records against a guessed class (a class row or an alert appears); a verifier that counts a
// granted key id without checking its signature (cases 4 to 7); one that does not bind the signature to the payload (case 7); an upload row
// left `received`; a refused file left in the inbox; a refusal that touches the active row or anything else in the bundles tree.
func TestAWronglySignedFileKeepsTheActiveVersionAndRaisesNoClassAlert(t *testing.T) {
	const v1 = 202612041200
	// stray signs with a key that is in no root: its signature is well formed and verifies against its own public key.
	stray := func(env *signv1.Envelope) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		env.Signatures = append(env.Signatures, &signv1.Signature{KeyId: manifest.KeyID(pub), Sig: ed25519.Sign(priv, manifest.SigningInput(env.PayloadType, env.Payload))})
	}
	// liftedOntoOtherPayload keeps the key-4 signature that was made over the first payload and puts a different manifest (version one higher)
	// under it, which is what a forger who has seen one genuine file can do.
	liftedOntoOtherPayload := func(env *signv1.Envelope) {
		m := &signv1.Manifest{}
		if err := proto.Unmarshal(env.Payload, m); err != nil {
			t.Fatal(err)
		}
		m.Version++
		p, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		env.Payload = p
	}
	for _, c := range []struct {
		name    string
		signers []int
		garbage []int
		tamper  func(*signv1.Envelope)
	}{
		{"a bundle key, which the catalog grant does not hold", []int{0}, nil, nil},
		{"the policy key twice, which the catalog grant does not hold", []int{2, 2}, nil, nil},
		{"a bundle key beside a bad signature of another bundle key", []int{0}, []int{1}, nil},
		{"the offline catalog key's id with a bad signature and no other signer", nil, []int{4}, nil},
		{"the panel catalog key's id with a bad signature and no other signer", nil, []int{3}, nil},
		{"a signer that is not in the root", nil, nil, stray},
		{"a real offline catalog signature lifted onto a changed payload", []int{4}, nil, liftedOntoOtherPayload},
	} {
		for _, withRow := range []bool{true, false} {
			name := c.name
			if !withRow {
				// A file with no upload row is what `ctrlz bundle import` leaves when the root changes after its own check, or a file copied in
				// by hand: its origin is cli, and it must not be given a class or an alert either.
				name += ", no upload row"
			}
			t.Run(name, func(t *testing.T) {
				k, imp, before := inboxKit(t)
				calls := len(imp.calls)
				classes := func() map[string]store.UpdateClass {
					k.db.mu.Lock()
					defer k.db.mu.Unlock()
					out := map[string]store.UpdateClass{}
					for n, v := range k.db.status {
						out[n] = v
					}
					return out
				}
				statusBefore := classes()
				treeBefore := treeOf(t, k.bundles)
				bundlesBefore := append([]store.Bundle(nil), k.db.bundles...)
				for i := 1; i <= 4; i++ {
					if i == 3 {
						k.clock.Add(25 * time.Hour)
					}
					k.garbage, k.tamper = c.garbage, c.tamper
					a := k.archive(signv1.Kind_KIND_FILTERS, 202612050000+uint64(i), map[string]string{"sources.json": fmt.Sprintf(`{"n":%d}`, i)}, c.signers...)
					k.garbage, k.tamper = nil, nil
					name := k.put(a)
					if withRow {
						up := store.BundleUpload{ID: uuid.New(), SHA256: sum(a), State: "received"}
						k.db.mu.Lock()
						k.db.uploads = append(k.db.uploads, up)
						k.db.mu.Unlock()
					}
					k.tick()
					for _, in := range k.inboxNames() {
						if in == name {
							t.Fatalf("file %d: the wrongly signed file stays in the inbox", i)
						}
					}
					if withRow {
						if got := k.db.uploads[len(k.db.uploads)-1]; got.State != "failed" || got.ErrorCode != string(updates.CodeSignature) {
							t.Fatalf("file %d: upload row %+v, want failed with signature", i, got)
						}
					} else if len(k.db.uploads) != 0 {
						t.Fatalf("file %d: upload rows %+v appeared for a file that had none", i, k.db.uploads)
					}
					before.same(t, fmt.Sprintf("wrongly signed file %d", i), readActive(t, k, v1), v1)
					// Every kind's rows, not only filters: a refusal that wrote a row of another kind fails here.
					if !reflect.DeepEqual(k.db.bundles, bundlesBefore) {
						t.Fatalf("file %d: bundle rows %+v, want the ones from before: %+v", i, k.db.bundles, bundlesBefore)
					}
					if got := classes(); !reflect.DeepEqual(got, statusBefore) {
						t.Fatalf("file %d: a class row moved: %+v, was %+v", i, got, statusBefore)
					}
					if len(k.db.alerts) != 0 {
						t.Fatalf("file %d: alerts %+v, want none for a file that names no class", i, k.db.alerts)
					}
					if len(imp.calls) != calls {
						t.Fatalf("file %d: the importer saw a file whose signature failed", i)
					}
					if !k.stagingEmpty() {
						t.Fatalf("file %d: staging left behind", i)
					}
					// Not one entry of the served tree changes, whatever version the forged filters file claimed.
					if got := treeOf(t, k.bundles); !reflect.DeepEqual(got, treeBefore) {
						t.Fatalf("file %d: the bundles tree changed: %v, was %v", i, got, treeBefore)
					}
				}
			})
		}
	}
}

// The exception the spec of 11.4 names: a filters file that verifies but carries the panel's own key (catalog_key signs geoip and dnsroot
// only) is refused `signature` after its kind is known, so it is a failure of its class like any refused file. This keeps the sentence of
// 11.4 and the code in step: a mutation that makes this one anonymous too, or the other kind of signature refusal named, fails here or in the
// test above.
func TestAFiltersFileSignedByThePanelKeyCountsAgainstItsClass(t *testing.T) {
	const v1 = 202612041200
	k, imp, before := inboxKit(t)
	calls := len(imp.calls)
	a := k.archive(signv1.Kind_KIND_FILTERS, 202612050000, map[string]string{"sources.json": "{}"}, 3)
	k.put(a)
	up := store.BundleUpload{ID: uuid.New(), SHA256: sum(a), State: "received"}
	k.db.uploads = append(k.db.uploads, up)
	k.tick()
	if got := k.db.uploads[len(k.db.uploads)-1]; got.State != "failed" || got.ErrorCode != "signature" {
		t.Fatalf("upload row %+v, want failed with signature", got)
	}
	if st := k.db.class("filters"); st.Failures != 1 || st.LastError != "signature" {
		t.Fatalf("class row %+v, want one failure with signature", st)
	}
	before.same(t, "a panel-key filters file", readActive(t, k, v1), v1)
	if len(imp.calls) != calls || len(k.db.bundlesOf("filters")) != 1 {
		t.Fatalf("the file reached the importer or left a row: calls %d rows %+v", len(imp.calls)-calls, k.db.bundlesOf("filters"))
	}
}

// Both kinds of refusal say which file it was, by the SHA-256 it is named by in the inbox: one refused on reading, and one the importer
// refused. Mutations: the attribute dropped from either line; the manifest's sum or the version logged in its place.
func TestARefusedFileIsNamedByItsHashInTheLog(t *testing.T) {
	const v1 = 202612041200
	var out bytes.Buffer
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Failed(updates.CodeBadFile)}
	k := newKit(t, func(c *updates.Config) {
		c.Importers = []updates.Importer{imp}
		c.Log = slog.New(slog.NewJSONHandler(&out, nil))
	})
	expired := k.put(k.archiveAt(signv1.Kind_KIND_FILTERS, v1, k.clock.Now().Unix()-100*86_400, 90*86_400, map[string]string{"sources.json": `{"v":1}`}, 4))
	k.tick()
	refused := k.put(k.archive(signv1.Kind_KIND_FILTERS, v1+1, map[string]string{"sources.json": `{"v":2}`}, 4))
	k.tick()
	if len(imp.calls) != 1 {
		t.Fatalf("the importer ran %d times, want once", len(imp.calls))
	}
	sums := map[string]string{}
	for _, line := range strings.Split(out.String(), "\n") {
		var rec struct {
			Msg    string `json:"msg"`
			SHA256 string `json:"sha256"`
		}
		if json.Unmarshal([]byte(line), &rec) == nil && rec.SHA256 != "" {
			sums[rec.Msg] = rec.SHA256
		}
	}
	for msg, name := range map[string]string{"bundle refused": expired, "import failed": refused} {
		if sums[msg] != strings.TrimSuffix(name, ".ctrlz") {
			t.Errorf("%q names %q, want the hash of %s", msg, sums[msg], name)
		}
	}
	if k.exists("filters/202612041201") {
		t.Error("the refused version left its directory")
	}
}
