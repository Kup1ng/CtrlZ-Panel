package updates_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// T-361, p6-ops 6.2 as built items 2 and 5, 6.6 and 11.4 (Bundles): the refusals of an offline or mirror file that survive_inbox_test.go and
// survive_mirror_test.go leave out. All of them run on the fake database; the same rows over real SQL are the tests of internal/app.

// manifestEnd is the offset where entry 1 of a bundle file ends, padding included: a 512-byte header, then the manifest's size rounded up to a block.
func manifestEnd(t *testing.T, a []byte) int {
	t.Helper()
	size, err := strconv.ParseUint(string(trimOctal(a[124:136])), 8, 64)
	if err != nil {
		t.Fatalf("the size field of entry 1: %v", err)
	}
	return 512 + (int(size)+511)/512*512
}

func trimOctal(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == 0 || b[len(b)-1] == ' ') {
		b = b[:len(b)-1]
	}
	return b
}

// withHeaderSize rewrites the size field of the first header and its checksum, so the header is a valid one that declares a different size.
func withHeaderSize(a []byte, size uint64) []byte {
	out := append([]byte(nil), a...)
	copy(out[124:136], fmt.Sprintf("%011o\x00", size))
	for i := 148; i < 156; i++ {
		out[i] = ' '
	}
	var sum uint64
	for _, c := range out[:512] {
		sum += uint64(c)
	}
	copy(out[148:156], fmt.Sprintf("%06o\x00 ", sum))
	return out
}

// addUpload gives a file the page's upload row, as a person's upload has.
func addUpload(k *kit, a []byte) {
	k.db.mu.Lock()
	k.db.uploads = append(k.db.uploads, store.BundleUpload{ID: uuid.New(), SHA256: sum(a), State: "received"})
	k.db.mu.Unlock()
}

func lastUpload(k *kit) store.BundleUpload {
	k.db.mu.Lock()
	defer k.db.mu.Unlock()
	return k.db.uploads[len(k.db.uploads)-1]
}

func classesOf(k *kit) map[string]store.UpdateClass {
	k.db.mu.Lock()
	defer k.db.mu.Unlock()
	out := map[string]store.UpdateClass{}
	for n, v := range k.db.status {
		out[n] = v
	}
	return out
}

// An update_failed alert says what the page needs to name: it is a warning, and its params carry the class, the code the class last failed with, and the
// version still in force, which is what "the previous version stays" shows an admin (6.6: an alert names key, version and code). Every other test reads
// the alert by kind and key alone, so a raise that passed version 0, the wrong code or the critical severity would have been green.
//
// Mutations: raise called with 0 or the failed file's version in place of the active one; the severity `critical`; the code left out of the params.
func TestTheUpdateFailedAlertNamesTheVersionInForceAndTheCode(t *testing.T) {
	const v1 = 202612041200
	k, _, _ := inboxKit(t)
	for i := 1; i <= 3; i++ {
		if i == 3 {
			k.clock.Add(25 * time.Hour)
		}
		// A version below the active one: refused not_fresh, after its class is known.
		k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612030000+uint64(i), map[string]string{"sources.json": fmt.Sprintf(`{"n":%d}`, i)}, 4))
		k.tick()
	}
	al := k.db.openAlerts(updates.AlertFailed)
	if len(al) != 1 {
		t.Fatalf("%d open alerts, want 1", len(al))
	}
	if al[0].Severity != "warning" {
		t.Errorf("severity %q, want warning", al[0].Severity)
	}
	var p struct {
		Class   string `json:"class"`
		Version int64  `json:"version"`
		Code    string `json:"code"`
	}
	if err := json.Unmarshal(al[0].Params, &p); err != nil {
		t.Fatalf("params do not read: %v: %s", err, al[0].Params)
	}
	if p.Class != "filters" || p.Version != v1 || p.Code != string(updates.CodeNotFresh) {
		t.Errorf("params %+v, want class filters, version %d (the one in force), code not_fresh", p, v1)
	}
}

// 11.4: "a file truncated after its manifest entry" keeps the previous version. The signature and the kind have been read by then, so the class is known:
// the refusal is `bad_file`, counts against the class, leaves no row, no staged file and no file in the inbox, and the third failure (or the 24-hour arm)
// raises one update_failed. The cut is made inside the first data entry, after its header.
//
// Mutations: a short body treated as anonymous (no class row moves, no alert); a refusal that leaves its staging directory or a bundles row; a file
// left in the inbox.
func TestAFileCutAfterItsManifestCountsAgainstItsClass(t *testing.T) {
	const v1 = 202612041200
	k, imp, before := inboxKit(t)
	calls := len(imp.calls)
	treeBefore := treeOf(t, k.bundles)
	bundlesBefore := append([]store.Bundle(nil), k.db.bundles...)
	for i := 1; i <= 3; i++ {
		if i == 3 {
			k.clock.Add(25 * time.Hour)
		}
		full := k.archive(signv1.Kind_KIND_FILTERS, 202612050000+uint64(i), map[string]string{"sources.json": fmt.Sprintf(`{"n":%d}`, i)}, 4)
		cut := full[:manifestEnd(t, full)+512+3]
		name := k.put(cut)
		addUpload(k, cut)
		k.tick()
		for _, in := range k.inboxNames() {
			if in == name {
				t.Fatalf("refusal %d: the cut file stays in the inbox", i)
			}
		}
		if got := lastUpload(k); got.State != "failed" || got.ErrorCode != string(updates.CodeBadFile) {
			t.Fatalf("refusal %d: upload row %+v, want failed with bad_file", i, got)
		}
		if st := k.db.class("filters"); st.Failures != i || st.LastError != string(updates.CodeBadFile) || st.State != "failing" {
			t.Fatalf("refusal %d: class row %+v, want %d failures with bad_file", i, st, i)
		}
		before.same(t, fmt.Sprintf("cut file %d", i), readActive(t, k, v1), v1)
		if !reflect.DeepEqual(k.db.bundles, bundlesBefore) {
			t.Fatalf("refusal %d: bundle rows changed: %+v", i, k.db.bundles)
		}
		if !k.stagingEmpty() {
			t.Fatalf("refusal %d: staging left behind", i)
		}
		if got := treeOf(t, k.bundles); !reflect.DeepEqual(got, treeBefore) {
			t.Fatalf("refusal %d: the bundles tree changed: %v, was %v", i, got, treeBefore)
		}
		if len(imp.calls) != calls {
			t.Fatalf("refusal %d: the importer saw a cut file", i)
		}
		if want := 0; i < 3 && len(k.db.openAlerts(updates.AlertFailed)) != want {
			t.Fatalf("refusal %d: an alert before the third failure", i)
		}
	}
	if al := k.db.openAlerts(updates.AlertFailed); len(al) != 1 || al[0].Key != "filters" {
		t.Fatalf("alerts %+v after three refusals, want exactly one for filters", al)
	}
}

// 11.4: "a file truncated inside its manifest entry, one whose manifest entry is above 6 MiB" is refused before the class is known: the upload row says
// failed with bad_file, no class row moves and no alert is raised, however many come over more than a day. The 6 MiB cap is read from the header, before
// the signature, so the second file is a valid archive whose first header declares 6 MiB plus one byte.
//
// Mutations: either case counted against a guessed class or raising an alert; an upload row left received; a refused file left in the inbox. The cap
// itself cannot be told from a short read by its outcome (both end `bad_file` with no class), so what this test pins is that the oversized header is
// refused anonymously and cheaply, not the number 6 MiB.
func TestAFileCutInsideItsManifestOrWithAnOversizedManifestNamesNoClass(t *testing.T) {
	for _, c := range []struct {
		name string
		make func(t *testing.T, full []byte) []byte
	}{
		{"cut in the middle of the manifest entry", func(t *testing.T, full []byte) []byte { return full[:512+(manifestEnd(t, full)-512)/2] }},
		{"cut inside the header of the manifest entry", func(_ *testing.T, full []byte) []byte { return full[:300] }},
		{"a manifest entry of 6 MiB and a byte", func(_ *testing.T, full []byte) []byte { return withHeaderSize(full, 6<<20+1) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			const v1 = 202612041200
			k, imp, before := inboxKit(t)
			calls := len(imp.calls)
			statusBefore := classesOf(k)
			treeBefore := treeOf(t, k.bundles)
			bundlesBefore := append([]store.Bundle(nil), k.db.bundles...)
			for i := 1; i <= 3; i++ {
				if i == 3 {
					k.clock.Add(25 * time.Hour)
				}
				full := k.archive(signv1.Kind_KIND_FILTERS, 202612050000+uint64(i), map[string]string{"sources.json": fmt.Sprintf(`{"n":%d}`, i)}, 4)
				a := c.make(t, full)
				name := k.put(a)
				addUpload(k, a)
				k.tick()
				for _, in := range k.inboxNames() {
					if in == name {
						t.Fatalf("file %d stays in the inbox", i)
					}
				}
				if got := lastUpload(k); got.State != "failed" || got.ErrorCode != string(updates.CodeBadFile) {
					t.Fatalf("file %d: upload row %+v, want failed with bad_file", i, got)
				}
				if got := classesOf(k); !reflect.DeepEqual(got, statusBefore) {
					t.Fatalf("file %d: a class row moved: %+v, was %+v", i, got, statusBefore)
				}
				if len(k.db.alerts) != 0 {
					t.Fatalf("file %d: alerts %+v, want none", i, k.db.alerts)
				}
				before.same(t, fmt.Sprintf("file %d", i), readActive(t, k, v1), v1)
				if !reflect.DeepEqual(k.db.bundles, bundlesBefore) || len(imp.calls) != calls || !k.stagingEmpty() {
					t.Fatalf("file %d: rows, importer calls or staging changed", i)
				}
				if got := treeOf(t, k.bundles); !reflect.DeepEqual(got, treeBefore) {
					t.Fatalf("file %d: the bundles tree changed: %v, was %v", i, got, treeBefore)
				}
			}
		})
	}
}

// 6.2 as built item 2 and 11.4: an expired root or an expired grant refuses a freshly signed file anonymously, `root_expired` or `grant_expired`, on the
// upload row only. No class row moves and no update_failed is raised, because trust_critical owns the expiry and a failure counted against a class would
// show the same fault twice. The file is signed by the right key and is fresh; only the root file on the host differs from the one that made v1 active.
//
// Mutations: expiry mapped to bad_file or signature (the code assertion fails); a refusal moved to a class (a class row moves, an alert appears).
func TestAnExpiredRootOrGrantIsRefusedAnonymously(t *testing.T) {
	for _, c := range []struct {
		name string
		want updates.Code
		edit func(k *kit)
	}{
		{"root", updates.CodeRootExpired, func(k *kit) { k.root.ExpiresAt = k.clock.Now().Unix() - 10 }},
		{"catalog grant", updates.CodeGrantExpired, func(k *kit) {
			for _, g := range k.root.Roles {
				if g.Role == signv1.Role_ROLE_CATALOG {
					g.ExpiresAt = k.clock.Now().Unix() - 10
				}
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			const v1 = 202612041200
			k, imp, _ := inboxKit(t)
			calls := len(imp.calls)
			c.edit(k)
			raw, err := trust.EncodeRoot(k.root)
			if err != nil {
				t.Fatal(err)
			}
			k.write(filepath.Join(k.trust, "root.json"), raw)
			statusBefore := classesOf(k)
			treeBefore := treeOf(t, k.bundles)
			bundlesBefore := append([]store.Bundle(nil), k.db.bundles...)
			for i := 1; i <= 3; i++ {
				if i == 3 {
					k.clock.Add(25 * time.Hour)
				}
				a := k.archive(signv1.Kind_KIND_FILTERS, 202612050000+uint64(i), map[string]string{"sources.json": fmt.Sprintf(`{"n":%d}`, i)}, 4)
				name := k.put(a)
				addUpload(k, a)
				k.tick()
				for _, in := range k.inboxNames() {
					if in == name {
						t.Fatalf("file %d stays in the inbox", i)
					}
				}
				if got := lastUpload(k); got.State != "failed" || got.ErrorCode != string(c.want) {
					t.Fatalf("file %d: upload row %+v, want failed with %s", i, got, c.want)
				}
				if got := classesOf(k); !reflect.DeepEqual(got, statusBefore) {
					t.Fatalf("file %d: a class row moved: %+v, was %+v", i, got, statusBefore)
				}
				if n := len(k.db.openAlerts(updates.AlertFailed)); n != 0 {
					t.Fatalf("file %d: %d update_failed alerts for an expiry that trust_critical owns", i, n)
				}
				if !reflect.DeepEqual(k.db.bundles, bundlesBefore) || len(imp.calls) != calls || !k.stagingEmpty() {
					t.Fatalf("file %d: rows, importer calls or staging changed", i)
				}
				if got := treeOf(t, k.bundles); !reflect.DeepEqual(got, treeBefore) {
					t.Fatalf("file %d: the bundles tree changed", i)
				}
			}
		})
	}
}

// 11.4, the mirror path with a version in force: a wrongly signed file that the mirror fetch brings counts against the class whose hint named it while the
// version already there stays: its row, its directory and the class's active version are what they were after every try. The existing test starts from a
// kit that holds no node version, so "the previous version stays" was never exercised on this route.
//
// Mutations: a refused mirror file that removes or demotes the held node row or its directory; one that clears the class's version.
func TestAWronglySignedMirrorFileLeavesTheNodeVersionInForce(t *testing.T) {
	const v1, v2 = 202612041200, 202612050000
	k := newKit(t, nil)
	good := k.archive(signv1.Kind_KIND_NODE, v1, map[string]string{"f": "one"}, 0, 1)
	k.put(good)
	k.tick()
	rows := k.db.bundlesOf("node")
	if len(rows) != 1 || rows[0].Version != v1 {
		t.Fatalf("setup: the first node file left rows %+v", rows)
	}
	classBefore := k.db.class("node")
	dirBefore, err := os.ReadFile(filepath.Join(k.bundles, "node", strconv.Itoa(v1), "f"))
	if err != nil {
		t.Fatalf("setup: the node file of v1 is not in the tree: %v", err)
	}
	treeBefore := treeOf(t, k.bundles)

	bad := k.archive(signv1.Kind_KIND_NODE, v2, map[string]string{"f": "two"}, 0) // one signature where the grant needs two
	g := &fakeGetter{bodies: map[string][]byte{
		"https://mirror.test/index.json":                              []byte(`{"node":{"version":` + strconv.Itoa(v2) + `,"file":"n.ctrlz","size":` + strconv.Itoa(len(bad)) + `}}`),
		"https://mirror.test/n.ctrlz":                                 bad,
		"https://api.github.com/repos/XTLS/Xray-core/releases/latest": []byte(`{"tag_name":"v1.2"}`),
	}}
	k.build(func(c *updates.Config) { c.Release, c.MirrorBase = g, "https://mirror.test" })
	nodeAlerts := func() int {
		n := 0
		for _, al := range k.db.openAlerts(updates.AlertFailed) {
			if al.Key == "node" {
				n++
			}
		}
		return n
	}
	for i, step := range []time.Duration{time.Hour, 20 * time.Minute, 2 * time.Hour, 7 * time.Hour} {
		k.clock.Add(step)
		k.tick()
		want := i + 1
		st := k.db.class("node")
		if st.Failures != want || st.LastError != "signature" {
			t.Fatalf("try %d: node row %+v, want %d failures with signature", want, st, want)
		}
		if !reflect.DeepEqual(k.db.bundlesOf("node"), rows) {
			t.Fatalf("try %d: node rows %+v, want the one of v1: %+v", want, k.db.bundlesOf("node"), rows)
		}
		if st.ActiveVersion == nil && classBefore.ActiveVersion != nil || st.ActiveVersion != nil && (classBefore.ActiveVersion == nil || *st.ActiveVersion != *classBefore.ActiveVersion) {
			t.Fatalf("try %d: the class's active version changed: %v, was %v", want, st.ActiveVersion, classBefore.ActiveVersion)
		}
		now, err := os.ReadFile(filepath.Join(k.bundles, "node", strconv.Itoa(v1), "f"))
		if err != nil || string(now) != string(dirBefore) {
			t.Fatalf("try %d: the file of the node version in force changed (%v)", want, err)
		}
		if got := treeOf(t, k.bundles); !reflect.DeepEqual(got, treeBefore) {
			t.Fatalf("try %d: the bundles tree changed: %v, was %v", want, got, treeBefore)
		}
		wantAlerts := 0
		if want >= 3 {
			wantAlerts = 1
		}
		if got := nodeAlerts(); got != wantAlerts {
			t.Fatalf("try %d: %d open update_failed alerts for node, want %d", want, got, wantAlerts)
		}
		if names := k.inboxNames(); len(names) != 0 {
			t.Fatalf("try %d: the refused mirror file stays in the inbox: %v", want, names)
		}
	}
}
