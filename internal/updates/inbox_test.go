package updates_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

func TestBinaryBundleIsStagedAndNothingIsActivated(t *testing.T) {
	k := newKit(t, nil)
	name := k.put(k.archive(signv1.Kind_KIND_NODE, 202612041200, map[string]string{"ctrlz-node": "binary", "packages.txt": "x"}, 0, 1))
	k.tick()

	b, ok := k.db.bundle("node", 202612041200)
	if !ok {
		t.Fatal("no row for the staged node bundle")
	}
	if b.State != "staged" || b.Signer != "offline" || b.Origin != "cli" || b.StoreRef != "node/202612041200" {
		t.Fatalf("row %+v: want staged, offline, cli", b)
	}
	if len(b.ManifestSHA256) != 32 || len(b.SHA256) != 32 {
		t.Fatal("the row holds no hashes")
	}
	for _, p := range []string{"manifest.json", "ctrlz-node", "packages.txt"} {
		if !k.exists("node/202612041200/" + p) {
			t.Fatalf("%s is not in the tree", p)
		}
	}
	for _, n := range k.inboxNames() {
		if n == name {
			t.Fatal("the imported file stays in the inbox")
		}
	}
	if !k.stagingEmpty() {
		t.Fatal("the staging directory was not removed")
	}
	st := k.db.class("node")
	if st.State != "ok" || st.LastOKAt == nil || st.Failures != 0 {
		t.Fatalf("class row %+v", st)
	}
}

// A set of OS packages names hundreds of files, so its signed manifest is far over the bound of a root envelope. The staging read it
// under the archive's bound and then refused it as a root envelope: the set the operator had just signed was bad_file.
func TestABundleWithAManifestOverTheRootEnvelopeBoundIsStaged(t *testing.T) {
	k := newKit(t, nil)
	files := map[string]string{}
	for i := range 400 {
		files[fmt.Sprintf("pool/main/l/linux-firmware-%03d/linux-firmware-%03d_20260619.git20260621-0ubuntu1_amd64.deb", i, i)] = "x"
	}
	k.put(k.archive(signv1.Kind_KIND_OS_DEBS, 202612041200, files, 0, 1))
	k.tick()

	b, ok := k.db.bundle("os_debs", 202612041200)
	if !ok {
		t.Fatalf("no row for the staged os_debs bundle; class row %+v", k.db.class("os_debs"))
	}
	if b.State != "staged" || b.Signer != "offline" {
		t.Fatalf("row %+v: want staged, offline", b)
	}
	st, err := os.Stat(filepath.Join(k.bundles, "os_debs", "202612041200", manifest.ArchiveManifestName))
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() <= 2*trust.MaxChainItem {
		t.Fatalf("the manifest is %d bytes, so this is not the case it is meant to be", st.Size())
	}
}

func TestEveryRefusalLeavesNothingAndIsRecorded(t *testing.T) {
	cases := []struct {
		name  string
		build func(k *kit) []byte
		want  updates.Code
		class string
	}{
		{"one bundle key of two", func(k *kit) []byte {
			return k.archive(signv1.Kind_KIND_NODE, 202612041200, map[string]string{"f": "x"}, 0)
		}, updates.CodeSignature, ""}, // the kind is read only after the signature holds, so no class row can name it
		{"the policy key signs a bundle", func(k *kit) []byte {
			return k.archive(signv1.Kind_KIND_NODE, 202612041200, map[string]string{"f": "x"}, 2, 2)
		}, updates.CodeSignature, ""},
		{"a catalog kind signed by a bundle key", func(k *kit) []byte {
			return k.archive(signv1.Kind_KIND_GEOIP, 202612041200, map[string]string{"country.mmdb": "x"}, 0, 1)
		}, updates.CodeSignature, ""},
		{"expired", func(k *kit) []byte {
			return k.archiveAt(signv1.Kind_KIND_NODE, 202612041200, k.clock.Now().Unix()-100*86_400, 90*86_400, map[string]string{"f": "x"}, 0, 1)
		}, updates.CodeNotFresh, "node"},
		{"dated ahead of the clock", func(k *kit) []byte {
			return k.archiveAt(signv1.Kind_KIND_NODE, 202612041200, k.clock.Now().Unix()+3*86_400, 90*86_400, map[string]string{"f": "x"}, 0, 1)
		}, updates.CodeNotFresh, "node"},
		{"the panel bundle goes to the host tool", func(k *kit) []byte {
			return k.archive(signv1.Kind_KIND_PANEL, 202612041200, map[string]string{"f": "x"}, 0, 1)
		}, updates.CodeKindRefused, "panel"},
		{"the reserved kinds", func(k *kit) []byte {
			return k.archive(signv1.Kind_KIND_IMAGES, 202612041200, map[string]string{"f": "x"}, 0, 1)
		}, updates.CodeKindRefused, ""},
		{"a garbage file", func(k *kit) []byte { return []byte("this is not a bundle at all, only text that is long enough") }, updates.CodeBadFile, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			k := newKit(t, nil)
			name := k.put(c.build(k))
			k.tick()
			if len(k.db.bundles) != 0 {
				t.Fatalf("a refused file made a row: %+v", k.db.bundles)
			}
			for _, n := range k.inboxNames() {
				if n == name {
					t.Fatal("the refused file stays in the inbox")
				}
			}
			if !k.stagingEmpty() {
				t.Fatal("staged files of a refused bundle are left behind")
			}
			for _, kind := range []string{"node", "geoip", "panel", "images"} {
				if k.exists(kind) {
					es, _ := os.ReadDir(filepath.Join(k.bundles, kind))
					if len(es) != 0 {
						t.Fatalf("%s holds %d entries after a refusal", kind, len(es))
					}
				}
			}
			if c.class != "" {
				st := k.db.class(c.class)
				if st.LastError != string(c.want) || st.Failures != 1 || st.State != "failing" {
					t.Fatalf("class %s row %+v, want failing with %s", c.class, st, c.want)
				}
			}
		})
	}
}

func TestLowerVersionIsAReplayAndTheSameVersionIsNoChange(t *testing.T) {
	k := newKit(t, nil)
	k.put(k.archive(signv1.Kind_KIND_NODE, 202612041200, map[string]string{"f": "one"}, 0, 1))
	k.tick()
	// An older version, validly signed, is refused.
	k.put(k.archive(signv1.Kind_KIND_NODE, 202612031200, map[string]string{"f": "old"}, 0, 1))
	k.tick()
	if got := len(k.db.bundlesOf("node")); got != 1 {
		t.Fatalf("%d rows after a replay, want 1", got)
	}
	if st := k.db.class("node"); st.LastError != string(updates.CodeNotFresh) {
		t.Fatalf("a replay recorded %q, want not_fresh", st.LastError)
	}
	// The same file again changes nothing: no second row, no second directory, and the failure of the replay is not cleared by it.
	k.put(k.archive(signv1.Kind_KIND_NODE, 202612041200, map[string]string{"f": "one"}, 0, 1))
	k.tick()
	if got := len(k.db.bundlesOf("node")); got != 1 {
		t.Fatalf("%d rows after the same file again, want 1", got)
	}
}

func TestSameVersionOtherContentIsAVersionConflict(t *testing.T) {
	k := newKit(t, nil)
	k.put(k.archive(signv1.Kind_KIND_NODE, 202612041200, map[string]string{"f": "one"}, 0, 1))
	k.tick()
	k.put(k.archive(signv1.Kind_KIND_NODE, 202612041200, map[string]string{"f": "two"}, 0, 1))
	k.tick()
	b, _ := k.db.bundle("node", 202612041200)
	if b.State != "staged" {
		t.Fatalf("the conflicting file changed the row: %+v", b)
	}
	data, err := os.ReadFile(filepath.Join(k.bundles, "node", "202612041200", "f"))
	if err != nil || string(data) != "one" {
		t.Fatalf("the tree holds %q (%v), want the first file's content", data, err)
	}
	if !k.stagingEmpty() {
		t.Fatal("the conflicting file left a staging directory")
	}
}

func TestFilesMissingRowIsStagedAgainByTheSameFile(t *testing.T) {
	k := newKit(t, nil)
	a := k.archive(signv1.Kind_KIND_NODE, 202612041200, map[string]string{"f": "one"}, 0, 1)
	k.put(a)
	k.tick()
	if err := os.RemoveAll(filepath.Join(k.bundles, "node", "202612041200")); err != nil {
		t.Fatal(err)
	}
	// A restart finds the row without its directory and fails it.
	k.build(nil)
	k.tick()
	b, _ := k.db.bundle("node", 202612041200)
	if b.State != "failed" || b.ErrorCode != "files_missing" {
		t.Fatalf("row %+v, want failed with files_missing", b)
	}
	k.put(a)
	k.tick()
	b, _ = k.db.bundle("node", 202612041200)
	if b.State != "staged" || !k.exists("node/202612041200/f") {
		t.Fatalf("row %+v, file back %v: want staged with its files", b, k.exists("node/202612041200/f"))
	}
}

func TestDataKindGoesToItsImporterAtOnce(t *testing.T) {
	filters := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Activated(77)}
	geoip := &recImporter{kind: signv1.Kind_KIND_GEOIP, result: updates.Activated(88)}
	k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{filters, geoip} })

	k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 4))
	k.put(k.archive(signv1.Kind_KIND_GEOIP, 202612041201, map[string]string{"country.mmdb": "c"}, 4))
	k.tick()
	k.tick()

	if len(filters.calls) != 1 || filters.calls[0].origin != updates.OriginCLI || filters.calls[0].m == nil || filters.calls[0].files["sources.json"] != "{}" {
		t.Fatalf("filters importer calls %+v", filters.calls)
	}
	fb, _ := k.db.bundle("filters", 202612041200)
	if fb.State != "active" || fb.Signer != "offline" {
		t.Fatalf("filters row %+v: a data bundle is active once imported, signed offline", fb)
	}
	if st := k.db.class("filters"); st.ActiveVersion == nil || *st.ActiveVersion != 77 || st.State != "ok" {
		t.Fatalf("filters class row %+v, want active version 77", st)
	}
	// geoip is published by the panel after the import (6.4): the file's own row must not take the active place from the Publish row.
	gb, _ := k.db.bundle("geoip", 202612041201)
	if gb.State != "staged" {
		t.Fatalf("geoip file row is %q, want staged (Publish makes the active row)", gb.State)
	}
}

func TestImporterAnswers(t *testing.T) {
	for _, c := range []struct {
		name      string
		res       updates.Result
		wantState string
		wantErr   string
		wantNote  string
		failures  int
	}{
		{"held", updates.Held("licence"), "staged", "held", "licence", 0},
		{"unchanged", updates.Unchanged(), "staged", "", "", 0},
		{"failed", updates.Failed(updates.CodeBadFile), "failed", "bad_file", "", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: c.res}
			k := newKit(t, func(cfg *updates.Config) { cfg.Importers = []updates.Importer{imp} })
			a := k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 4)
			k.put(a)
			up := store.BundleUpload{ID: uuid.New(), SHA256: sum(a), State: "received"}
			k.db.uploads = append(k.db.uploads, up)
			k.tick()
			b, _ := k.db.bundle("filters", 202612041200)
			if b.State != c.wantState || b.Signer != "offline" || b.Origin != "upload" {
				t.Fatalf("row %+v, want %s, signed by catalog_offline, origin upload", b, c.wantState)
			}
			st := k.db.class("filters")
			if st.LastError != c.wantErr || st.AvailableNote != c.wantNote || st.Failures != c.failures {
				t.Fatalf("class row %+v", st)
			}
			wantUp := "taken"
			if c.wantState == "failed" {
				wantUp = "failed"
			}
			if got := k.db.uploads[0]; got.State != wantUp || (wantUp == "failed" && got.ErrorCode != "bad_file") {
				t.Fatalf("upload row %+v, want %s", got, wantUp)
			}
		})
	}
}

func TestDataKindWithNoImporterStaysStagedAndSaysSo(t *testing.T) {
	k := newKit(t, nil)
	k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 4))
	k.tick()
	b, _ := k.db.bundle("filters", 202612041200)
	if b.State != "staged" {
		t.Fatalf("row %+v", b)
	}
	if st := k.db.class("filters"); st.AvailableNote != "no_importer" {
		t.Fatalf("class row %+v, want the note no_importer", st)
	}
}

func TestAnImporterThatCannotRunTakesTheStagedVersionBack(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, err: os.ErrDeadlineExceeded}
	k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	name := k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 4))
	if err := k.eng.Tick(t.Context()); err == nil {
		t.Fatal("the tick hides an importer that could not continue")
	}
	if len(k.db.bundles) != 0 || k.exists("filters/202612041200") {
		t.Fatal("the version stays staged, so the file read again would be found unchanged and never imported")
	}
	found := false
	for _, n := range k.inboxNames() {
		found = found || n == name
	}
	if !found {
		t.Fatal("the file left the inbox although it was not imported")
	}
	imp.err = nil
	imp.result = updates.Activated(5)
	k.tick()
	if b, ok := k.db.bundle("filters", 202612041200); !ok || b.State != "active" {
		t.Fatalf("the retry did not import the file: %+v", b)
	}
}

func TestSignerOfACatalogBundleIsJudgedByTheKeyList(t *testing.T) {
	k := newKit(t, nil)
	// A catalog grant key that catalog-keys.json names in neither list: the key id is the root's, the list is the host's.
	if err := os.WriteFile(filepath.Join(k.trust, "catalog-keys.json"), []byte(`{"panel": [], "offline": []}`), 0o644); err != nil {
		t.Fatal(err)
	}
	k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 4))
	k.tick()
	if len(k.db.bundles) != 0 {
		t.Fatal("a catalog bundle whose key is in neither list was staged")
	}
	if st := k.db.class("filters"); st.LastError != "signature" {
		t.Fatalf("class row %+v, want signature", st)
	}
}

func TestAFileThatIsNotWhatItsNameSaysIsRefused(t *testing.T) {
	k := newKit(t, nil)
	a := k.archive(signv1.Kind_KIND_NODE, 202612041200, map[string]string{"f": "x"}, 0, 1)
	name := k.put(a)
	// The same bytes under another hash: the name is the hash of the bytes, and this one is not.
	other := k.archive(signv1.Kind_KIND_NODE, 202612041300, map[string]string{"f": "y"}, 0, 1)
	if err := os.WriteFile(filepath.Join(k.inbox, name), other, 0o644); err != nil {
		t.Fatal(err)
	}
	k.tick()
	if len(k.db.bundles) != 0 {
		t.Fatal("a file whose bytes do not match its name was staged")
	}
	if !k.stagingEmpty() {
		t.Fatal("staged files were left")
	}
}

func TestJunkInTheInboxIsRemovedAndTheNextFileIsImported(t *testing.T) {
	k := newKit(t, nil)
	good := k.put(k.archive(signv1.Kind_KIND_NODE, 202612041200, map[string]string{"f": "x"}, 0, 1))
	k.write(filepath.Join(k.inbox, "notes.txt"), []byte("hello"))
	if err := os.Mkdir(filepath.Join(k.inbox, "0000000000000000000000000000000000000000000000000000000000000000.ctrlz"), 0o755); err != nil {
		t.Fatal(err)
	}
	k.write(filepath.Join(k.inbox, "3a.ctrlz"), []byte("short name"))
	k.tick()
	if _, ok := k.db.bundle("node", 202612041200); !ok {
		t.Fatal("the good file was not imported")
	}
	for _, n := range k.inboxNames() {
		if n == good || n == "notes.txt" || n == "3a.ctrlz" || n[0] == '0' {
			t.Fatalf("%s is still in the inbox", n)
		}
	}
}

func TestPartFilesStayADayUnlessAnUploadNamesThem(t *testing.T) {
	k := newKit(t, nil)
	named := uuid.New()
	k.db.uploads = append(k.db.uploads, store.BundleUpload{ID: named, State: "open"})
	for _, id := range []string{named.String(), uuid.NewString()} {
		k.write(filepath.Join(k.inbox, id+".part"), []byte("half"))
		// The file system stamps real time; the clock of the test is another, so the file is dated by it.
		if err := os.Chtimes(filepath.Join(k.inbox, id+".part"), epoch, epoch); err != nil {
			t.Fatal(err)
		}
	}
	k.tick()
	if len(k.inboxNames()) != 2 {
		t.Fatalf("young part files were removed: %v", k.inboxNames())
	}
	k.clock.Add(25 * time.Hour)
	k.tick()
	names := k.inboxNames()
	if len(names) != 1 || names[0] != named.String()+".part" {
		t.Fatalf("after a day the inbox holds %v, want only the part an open upload names", names)
	}
}

func TestAFileThatDoesNotFitWaitsAndASmallOnePasses(t *testing.T) {
	k := newKit(t, nil)
	big := k.archive(signv1.Kind_KIND_NODE, 202612041200, map[string]string{"f": string(make([]byte, 20000))}, 0, 1)
	small := k.archive(signv1.Kind_KIND_UNBOUND, 202612041201, map[string]string{"f": "x"}, 0, 1)
	bn := k.put(big)
	// Older than the small file, so it goes first when it fits.
	if err := os.Chtimes(filepath.Join(k.inbox, bn), epoch.Add(-time.Hour), epoch.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	k.put(small)
	// 10 percent of the filesystem plus the file must be free: 10,000 free of 100,000 holds the small file (a few KiB) and not the big one.
	k.total, k.free = 100_000, 14_000
	k.tick()
	if _, ok := k.db.bundle("node", 202612041200); ok {
		t.Fatal("a file that does not fit was imported")
	}
	k.tick()
	if _, ok := k.db.bundle("unbound", 202612041201); !ok {
		t.Fatal("the small file did not pass the one that does not fit")
	}
	if got := k.db.class("node"); got.Failures != 0 {
		t.Fatalf("no_space counted as a failure: %+v", got)
	}
	found := false
	for _, n := range k.inboxNames() {
		found = found || n == bn
	}
	if !found {
		t.Fatal("the big file left the inbox before a day")
	}
	// An hour later, with room, it is tried again.
	k.free = 1 << 30
	k.total = 1 << 31
	k.clock.Add(61 * time.Minute)
	k.tick()
	if _, ok := k.db.bundle("node", 202612041200); !ok {
		t.Fatal("the held file was not tried again after an hour")
	}
}

func TestAFileThatNeverFitsIsDeletedAfterADay(t *testing.T) {
	k := newKit(t, nil)
	name := k.put(k.archive(signv1.Kind_KIND_NODE, 202612041200, map[string]string{"f": "x"}, 0, 1))
	k.total, k.free = 100_000, 10
	k.tick()
	if err := os.Chtimes(filepath.Join(k.inbox, name), epoch, epoch); err != nil {
		t.Fatal(err)
	}
	k.clock.Add(25 * time.Hour)
	k.tick()
	if len(k.inboxNames()) != 0 {
		t.Fatalf("the file is still in the inbox a day after it came: %v", k.inboxNames())
	}
}

func TestTwoUploadsOfOneFileBothEndWell(t *testing.T) {
	k := newKit(t, nil)
	a := k.archive(signv1.Kind_KIND_NODE, 202612041200, map[string]string{"f": "x"}, 0, 1)
	k.put(a)
	for i := 0; i < 2; i++ {
		k.db.uploads = append(k.db.uploads, store.BundleUpload{ID: uuid.New(), AdminID: uuid.New(), SHA256: sum(a), State: "received"})
	}
	k.tick()
	for _, u := range k.db.uploads {
		if u.State != "taken" {
			t.Fatalf("upload %+v, want taken", u)
		}
	}
}

func TestARefusedUploadIsFailedWithItsCode(t *testing.T) {
	k := newKit(t, nil)
	a := k.archive(signv1.Kind_KIND_NODE, 202612041200, map[string]string{"f": "x"}, 0)
	k.put(a)
	k.db.uploads = append(k.db.uploads, store.BundleUpload{ID: uuid.New(), SHA256: sum(a), State: "received"})
	k.tick()
	if u := k.db.uploads[0]; u.State != "failed" || u.ErrorCode != "signature" {
		t.Fatalf("upload %+v, want failed with signature", u)
	}
}

func TestNoRootMeansTheFileIsKeptNotRefused(t *testing.T) {
	k := newKit(t, nil)
	name := k.put(k.archive(signv1.Kind_KIND_NODE, 202612041200, map[string]string{"f": "x"}, 0, 1))
	if err := os.Remove(filepath.Join(k.trust, "root.json")); err != nil {
		t.Fatal(err)
	}
	if err := k.eng.Tick(t.Context()); err == nil {
		t.Fatal("a missing root is not reported")
	}
	found := false
	for _, n := range k.inboxNames() {
		found = found || n == name
	}
	if !found {
		t.Fatal("an upload was thrown away because the host has no root yet")
	}
}

// CB1 (p6-catalog 13): filters and services install only from a bundle that catalog_offline signed. The online key signs geoip and dnsroot, so a
// filters or services bundle under it is refused as `signature` and the importer is never called. It is refused before its row is written,
// so it claims no version (CB1-r1-1, r1-6).
func TestAFiltersOrServicesBundleSignedByThePanelKeyIsRefused(t *testing.T) {
	for _, c := range []struct {
		name  string
		kind  signv1.Kind
		class string
	}{
		{"filters", signv1.Kind_KIND_FILTERS, "filters"},
		{"services", signv1.Kind_KIND_SERVICES, "services"},
	} {
		t.Run(c.name, func(t *testing.T) {
			imp := &recImporter{kind: c.kind, result: updates.Activated(7)}
			k := newKit(t, func(cfg *updates.Config) { cfg.Importers = []updates.Importer{imp} })
			k.put(k.archive(c.kind, 202612041200, map[string]string{"sources.json": "{}"}, 3))
			k.tick()
			if len(imp.calls) != 0 {
				t.Fatalf("the importer ran %d times on a bundle the panel's key signed", len(imp.calls))
			}
			if b, ok := k.db.bundle(c.class, 202612041200); ok {
				t.Fatalf("a bundle the panel's key signed left a row %+v, which would claim its version", b)
			}
			if st := k.db.class(c.class); st.LastError != "signature" || st.Failures != 1 || st.ActiveVersion != nil {
				t.Fatalf("class row %+v: want one failure with the code signature and nothing active", st)
			}
		})
	}
}

// The old catalog_key stays the panel's after `keys --new catalog` (it is in the panel list) and the offline list never takes it, so a key
// listed in both files is still refused for these kinds, and the same bundle under catalog_offline is taken.
func TestAKeyListedInBothFilesStillCannotSignFilters(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Activated(7)}
	k := newKit(t, func(cfg *updates.Config) { cfg.Importers = []updates.Importer{imp} })
	id3 := hex.EncodeToString(manifest.KeyID(k.priv[3].Public().(ed25519.PublicKey)))
	id4 := hex.EncodeToString(manifest.KeyID(k.priv[4].Public().(ed25519.PublicKey)))
	both := trust.CatalogKeys{Panel: []string{id3}, Offline: []string{id3, id4}}
	raw, err := both.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(k.trust, trust.CatalogKeysFile), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 3))
	k.tick()
	if len(imp.calls) != 0 {
		t.Fatal("a key in both lists signed a filters bundle that the importer then read")
	}
	k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041300, map[string]string{"sources.json": "{}"}, 4))
	k.tick()
	if len(imp.calls) != 1 {
		t.Fatalf("importer calls %d: the offline key's bundle must be imported", len(imp.calls))
	}
}

// geoip is the other data kind the panel signs, so a bundle of it under the panel's key still reaches its importer.
func TestAGeoipBundleSignedByThePanelKeyStillReachesItsImporter(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_GEOIP, result: updates.Activated(9)}
	k := newKit(t, func(cfg *updates.Config) { cfg.Importers = []updates.Importer{imp} })
	k.put(k.archive(signv1.Kind_KIND_GEOIP, 202612041200, map[string]string{"country.mmdb": "c"}, 3))
	k.tick()
	if len(imp.calls) != 1 {
		t.Fatalf("importer calls %d, want 1", len(imp.calls))
	}
}

// CB1-r1-1 and r1-6: a refused panel-signed bundle with a high version must not move the kind's rollback high-water mark, or a thief of
// catalog_key could block every genuine offline bundle below it.
func TestARefusedPanelSignedBundleDoesNotRaiseTheRollbackMark(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Activated(7)}
	k := newKit(t, func(cfg *updates.Config) { cfg.Importers = []updates.Importer{imp} })
	k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041500, map[string]string{"sources.json": "{}"}, 3))
	k.tick()
	if len(imp.calls) != 0 {
		t.Fatal("the importer ran on a bundle the panel's key signed")
	}
	k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 4))
	k.tick()
	if len(imp.calls) != 1 {
		t.Fatalf("importer calls %d: a genuine offline bundle below the refused one was taken as a rollback", len(imp.calls))
	}
	if b, ok := k.db.bundle("filters", 202612041200); !ok || b.Signer != "offline" {
		t.Fatalf("row %+v (%v): want the offline bundle staged", b, ok)
	}
}

// An upload that does not fit is finished, because the console follows its row. It fails when the row stays `received` (the dialog then says
// "being checked" for ever) and when the file stays in the inbox, where a later pass would import what the operator was told had failed.
func TestAnUploadThatDoesNotFitEndsNoSpace(t *testing.T) {
	k := newKit(t, nil)
	a := k.archive(signv1.Kind_KIND_NODE, 202612041200, map[string]string{"f": string(make([]byte, 20000))}, 0, 1)
	k.put(a)
	up := store.BundleUpload{ID: uuid.New(), SHA256: sum(a), State: "received"}
	k.db.uploads = append(k.db.uploads, up)
	k.total, k.free = 100_000, 14_000
	k.tick()
	if got := k.db.uploads[len(k.db.uploads)-1]; got.State != "failed" || got.ErrorCode != string(updates.CodeNoSpace) {
		t.Fatalf("upload row %s %q, want failed no_space", got.State, got.ErrorCode)
	}
	if n := k.inboxNames(); len(n) != 0 {
		t.Fatalf("the inbox still holds %v", n)
	}
}
