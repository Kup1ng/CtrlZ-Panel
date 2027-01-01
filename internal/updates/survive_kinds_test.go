package updates_test

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// T-361 (D2), p6-ops 11.4 (first sentence of Bundles: "of every kind"): a refused offline file leaves the version already in place alone, for the
// six kinds that TestARefusedOfflineFileKeepsTheActiveVersionAndAlertsOnce does not run (it runs filters): services and dnsroot, which have an importer,
// and node, xray, unbound and os_debs, which stay staged. For each kind one good file is taken first, and for the four with no importer it is activated by the
// operator's request (T-361 c), so that every kind has an active version that a refusal could take away. Then four kinds of refusal, each in its own subtest: an
// expired manifest, a version below the highest the kind holds, a file cut after its manifest entry, and the same version with another manifest hash
// (`version_conflict`, 6.2 item 4). After each of three refusals:
//   - the refused file has left the inbox and no staging is left;
//   - the row of the first version, its files and the class's active_version are as they were, and no other row exists (a file refused before the
//     importer makes no row);
//   - the class row counts n failures with the refusal's code (not_fresh, or bad_file for the cut) and is `failing`;
//   - there is no update_failed alert after the first and the second refusal, and exactly one after the third (the three-in-a-row arm, no clock moved), and
//     its params name the first version, the one in use.
//
// A good file then ends the streak and the alert (a version above the first).
//
// unbound and os_debs have no importer and two signers, like node and xray; os_debs is the one kind whose name (`os_debs`, the bundles table) differs from
// its class (`os`), so a refusal recorded on the wrong class row fails there. A third refusal, a file cut after its manifest entry, records bad_file.
//
// Mutations that fail it: a refusal that records no failure for a kind (the count or the alert is wrong), or records it against another class; a
// refusal that removes, replaces or deactivates the first version's row or directory (the snapshot differs); an expired or lower file that reaches
// the importer or leaves a row (an extra row); a same-version file with another manifest that overwrites the row or the directory, or whose code is not
// version_conflict, or that leaves its staging; an alert raised before the third refusal, twice, or not closed by a good file; a refusal left in
// the inbox.
func TestARefusedOfflineFileOfEveryKindKeepsWhatIsInPlaceAndAlertsOnce(t *testing.T) {
	const v1 = uint64(202612041200)
	kinds := offlineKinds()
	refusals := []struct {
		name string
		// code is what the class row records for the refusal.
		code updates.Code
		// make builds the n-th refused file of the kind.
		make func(k *kit, kind signv1.Kind, signers []int, files func(int) map[string]string, n int) []byte
	}{
		{"expired", updates.CodeNotFresh, func(k *kit, kind signv1.Kind, signers []int, files func(int) map[string]string, n int) []byte {
			return k.archiveAt(kind, v1+uint64(1000+n), k.clock.Now().Unix()-100*86_400, 90*86_400, files(100+n), signers...)
		}},
		{"lower version", updates.CodeNotFresh, func(k *kit, kind signv1.Kind, signers []int, files func(int) map[string]string, n int) []byte {
			return k.archive(kind, v1-uint64(1000+n), files(200+n), signers...)
		}},
		// A file cut inside its first data entry, after the manifest entry: the signature and the kind have been read, so the class is known and the
		// refusal counts against it, with bad_file (11.4, first sentence of Bundles).
		{"cut after the manifest", updates.CodeBadFile, func(k *kit, kind signv1.Kind, signers []int, files func(int) map[string]string, n int) []byte {
			full := k.archive(kind, v1+uint64(3000+n), files(300+n), signers...)
			return full[:manifestEnd(k.t, full)+512+3]
		}},
		// The same version with another manifest hash (6.2 item 4): it passes the freshness check (the version is not below the highest) and is refused by
		// the commit, after the staging was written, so the staging has to be taken back too.
		{"same version other manifest", updates.CodeVersionClash, func(k *kit, kind signv1.Kind, signers []int, files func(int) map[string]string, n int) []byte {
			return k.archive(kind, v1, files(400+n), signers...)
		}},
	}
	for _, kc := range kinds {
		for _, rc := range refusals {
			t.Run(kc.name+" "+rc.name, func(t *testing.T) {
				var imp *recImporter
				k := newKit(t, func(c *updates.Config) {
					if kc.importer {
						imp = &recImporter{kind: kc.kind, result: updates.Activated(v1)}
						c.Importers = []updates.Importer{imp}
					}
				})
				kn := updates.KindName(kc.kind)
				k.put(k.archive(kc.kind, v1, kc.files(0), kc.signers...))
				k.tick()
				if st := k.db.class(kc.class); st.Failures != 0 {
					t.Fatalf("the first file left the class failing: %+v", st)
				}
				if len(k.db.bundlesOf(kn)) != 1 {
					t.Fatalf("the first file made %d rows, want 1: %+v", len(k.db.bundlesOf(kn)), k.db.bundlesOf(kn))
				}
				if !kc.importer {
					// A kind with no importer stays staged and has no active version, so "the previous version stays" would compare nil with nil.
					// Name it the way an operator does (6.2 item 5, `:activate`), then check that it is the version the class row holds.
					id := k.request("activate", kn, kc.class, int64(v1))
					k.tick()
					if got := k.result(id); got != "ok" {
						t.Fatalf("activating the first version: result %q, want ok", got)
					}
				}
				if st := k.db.class(kc.class); st.ActiveVersion == nil || *st.ActiveVersion != int64(v1) {
					t.Fatalf("before the refusals the class row's active version is %v, want %d", st.ActiveVersion, v1)
				}
				dir := filepath.Join(k.bundles, kn, strconv.FormatUint(v1, 10))
				rowOf := func() []store.Bundle {
					var out []store.Bundle
					for _, b := range k.db.bundlesOf(kn) {
						if b.Version == int64(v1) {
							out = append(out, b)
						}
					}
					return out
				}
				wantRow, wantTree, wantClass := rowOf(), treeOf(t, dir), k.db.class(kc.class).ActiveVersion
				if len(wantRow) != 1 || len(wantTree) < 2 {
					t.Fatalf("setup: %d rows and %d entries of the first version", len(wantRow), len(wantTree))
				}
				calls := 0
				if imp != nil {
					calls = len(imp.calls)
				}

				for n := 1; n <= 3; n++ {
					name := k.put(rc.make(k, kc.kind, kc.signers, kc.files, n))
					k.tick()
					for _, in := range k.inboxNames() {
						if in == name {
							t.Fatalf("refusal %d: the refused file stays in the inbox", n)
						}
					}
					st := k.db.class(kc.class)
					if st.Failures != n || st.LastError != string(rc.code) || st.State != "failing" {
						t.Fatalf("refusal %d: class row %+v, want %d failures with %s", n, st, n, rc.code)
					}
					if !reflect.DeepEqual(rowOf(), wantRow) {
						t.Fatalf("refusal %d: the row of the first version is %+v, was %+v", n, rowOf(), wantRow)
					}
					if len(k.db.bundlesOf(kn)) != 1 {
						t.Fatalf("refusal %d: a file refused before the importer left rows: %+v", n, k.db.bundlesOf(kn))
					}
					if got := treeOf(t, dir); !reflect.DeepEqual(got, wantTree) {
						t.Fatalf("refusal %d: the files of the first version are %v, were %v", n, got, wantTree)
					}
					if got := st.ActiveVersion; !sameInt64(got, wantClass) {
						t.Fatalf("refusal %d: the class's active version is %v, was %v", n, got, wantClass)
					}
					if imp != nil && len(imp.calls) != calls {
						t.Fatalf("refusal %d: the importer saw a file that fails the archive reader", n)
					}
					if !k.stagingEmpty() {
						t.Fatalf("refusal %d: staging left behind", n)
					}
					alerts := len(k.db.openAlerts("update_failed"))
					switch {
					case n < 3 && alerts != 0:
						t.Fatalf("refusal %d: %d update_failed alerts, want none before the third", n, alerts)
					case n == 3 && alerts != 1:
						t.Fatalf("refusal 3: %d update_failed alerts, want exactly one", alerts)
					}
					if n == 3 {
						// The alert names the version in use, which is the first one (T-361 c). Mutation: the alert raised with version 0 or with the
						// version of a refused file.
						var p struct {
							Version int64 `json:"version"`
						}
						if err := json.Unmarshal(k.db.openAlerts("update_failed")[0].Params, &p); err != nil || p.Version != int64(v1) {
							t.Fatalf("refusal 3: the alert's params name version %d (%v), want %d", p.Version, err, v1)
						}
					}
				}

				// A good file of a higher version ends the streak and closes the alert.
				if imp != nil {
					imp.result = updates.Activated(v1 + 5000)
				}
				k.put(k.archive(kc.kind, v1+5000, kc.files(9), kc.signers...))
				k.tick()
				if st := k.db.class(kc.class); st.Failures != 0 || st.LastError != "" {
					t.Fatalf("after a good file the class row is %+v, want no failure", st)
				}
				if n := len(k.db.openAlerts("update_failed")); n != 0 {
					t.Fatalf("%d update_failed alerts stay open after a good file", n)
				}
			})
		}
	}
}

// kindCase is one of the six kinds the every-kind tables run: node, xray, unbound and os_debs have no importer, services and dnsroot have one.
type kindCase struct {
	name    string
	kind    signv1.Kind
	class   string
	signers []int
	files   func(n int) map[string]string
	// importer is true for a data kind: the kit registers a recording importer that activates the good files.
	importer bool
}

// offlineKinds is the table of the six kinds. os_debs is the one kind whose name (the bundles table) differs from its class (`os`).
func offlineKinds() []kindCase {
	return []kindCase{
		{"services", signv1.Kind_KIND_SERVICES, "services", []int{4}, func(n int) map[string]string { return map[string]string{"sources.json": fmt.Sprintf(`{"n":%d}`, n)} }, true},
		{"dnsroot", signv1.Kind_KIND_DNSROOT, "dnsroot", []int{4}, func(n int) map[string]string { return map[string]string{"root.zone": fmt.Sprintf("zone %d\n", n)} }, true},
		{"node", signv1.Kind_KIND_NODE, "node", []int{0, 1}, func(n int) map[string]string { return map[string]string{"ctrlz-node": fmt.Sprintf("binary %d", n)} }, false},
		{"xray", signv1.Kind_KIND_XRAY, "xray", []int{0, 1}, func(n int) map[string]string { return map[string]string{"xray": fmt.Sprintf("binary %d", n)} }, false},
		// Both are release kinds like node and xray (classes.go), so two signers. os_debs is the one kind whose name differs from its class (`os`).
		{"unbound", signv1.Kind_KIND_UNBOUND, "unbound", []int{0, 1}, func(n int) map[string]string { return map[string]string{"unbound": fmt.Sprintf("binary %d", n)} }, false},
		{"os_debs", signv1.Kind_KIND_OS_DEBS, "os", []int{0, 1}, func(n int) map[string]string { return map[string]string{"os.deb": fmt.Sprintf("package %d", n)} }, false},
	}
}

func sameInt64(a, b *int64) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// T-361 (a), p6-ops 11.4 (first sentence of Bundles: a replayed file of every kind, the very same bytes again, is no change with no alert) and 6.2 item 4 and 5: the very bytes of
// an older file, put in the inbox again after a newer version is in, are "the same file again". Nothing changes: no new row, the rows and files of both
// versions as they were, the importer of services and dnsroot not called again, and the inbox and the staging empty. It is NOT a failure of the class: item 5
// says an unchanged file records nothing in the class row beyond last_try_at, and the as-built note of item 4 says the same bytes are "no change" for every
// kind. (A lower version with other bytes is a different file: it counts as `not_fresh`, which is in the table above and not stated by that note.) So the class row is the same before and
// after, with a failure already on it kept and not cleared, and no alert is raised. This is pinned here as the spec says it; a replay that counted as a
// failure would raise update_failed on an operator who re-uploaded a file by mistake.
//
// Mutations: the `newer` guard of commit (stage.go) dropped or broken: for dnsroot, whose file's own row stays staged (the panel's Publish makes the active one),
// the old file goes to the importer again and the call count rises (services is not caught by it, its row is no longer staged); the replay check of
// `highest` (highestSeen) dropped: the old file is refused not_fresh, the failure count rises and the alert comes; a replay that removes or re-stages its
// row or directory: the snapshots differ.
func TestAReplayedOfflineFileOfEveryKindChangesNothing(t *testing.T) {
	const v1, v2 = uint64(202612041200), uint64(202612041200 + 1000)
	for _, kc := range offlineKinds() {
		t.Run(kc.name, func(t *testing.T) {
			var imp *recImporter
			k := newKit(t, func(c *updates.Config) {
				if kc.importer {
					imp = &recImporter{kind: kc.kind, result: updates.Activated(v1)}
					c.Importers = []updates.Importer{imp}
				}
			})
			kn := updates.KindName(kc.kind)
			old := k.archive(kc.kind, v1, kc.files(0), kc.signers...)
			k.put(old)
			k.tick()
			if !kc.importer {
				// A kind with no importer stays staged with no active version, so the replay would compare nil with nil (the gap T361-c closed in the
				// refusal table). Activate v1 the way an operator does (6.2 item 5, `:activate`), so a replay that cleared or moved active_version, or
				// deactivated a row, shows in the class row and in the explicit check below.
				id := k.request("activate", kn, kc.class, int64(v1))
				k.tick()
				if got := k.result(id); got != "ok" {
					t.Fatalf("setup: activating v1: result %q, want ok", got)
				}
			}
			if imp != nil {
				imp.result = updates.Activated(v2)
			}
			k.put(k.archive(kc.kind, v2, kc.files(1), kc.signers...))
			k.tick()
			if rows := k.db.bundlesOf(kn); len(rows) != 2 || rows[1].Version != int64(v2) {
				t.Fatalf("setup: rows %+v, want v1 and the newer v2 above it", rows)
			}
			if st := k.db.class(kc.class); st.Failures != 0 {
				t.Fatalf("setup: the class is failing after two good files: %+v", st)
			}

			type snap struct {
				rows  []store.Bundle
				trees [2]map[string]int64
				class store.UpdateClass
				calls int
			}
			take := func() snap {
				s := snap{rows: k.db.bundlesOf(kn), class: k.db.class(kc.class)}
				s.trees[0] = treeOf(t, filepath.Join(k.bundles, kn, strconv.FormatUint(v1, 10)))
				s.trees[1] = treeOf(t, filepath.Join(k.bundles, kn, strconv.FormatUint(v2, 10)))
				if imp != nil {
					s.calls = len(imp.calls)
				}
				// last_try_at is the one field an unchanged file may move (6.2 item 5); the clock of the kit is still, but the test does not lean on it.
				s.class.LastTryAt = nil
				return s
			}
			replay := func(step string, before snap) {
				t.Helper()
				name := k.put(old)
				k.tick()
				for _, in := range k.inboxNames() {
					if in == name {
						t.Fatalf("%s: the replayed file stays in the inbox", step)
					}
				}
				if !k.stagingEmpty() {
					t.Fatalf("%s: staging left behind", step)
				}
				after := take()
				if !reflect.DeepEqual(after.rows, before.rows) {
					t.Fatalf("%s: rows %+v, were %+v", step, after.rows, before.rows)
				}
				if !reflect.DeepEqual(after.trees, before.trees) {
					t.Fatalf("%s: files %v, were %v", step, after.trees, before.trees)
				}
				if after.calls != before.calls {
					t.Fatalf("%s: the importer ran %d times, was %d: the old file was sent to it again", step, after.calls, before.calls)
				}
				if !reflect.DeepEqual(after.class, before.class) {
					t.Fatalf("%s: class row %+v, was %+v: a replay of the same bytes is no change", step, after.class, before.class)
				}
				if open := k.db.openAlerts("update_failed"); len(open) != 0 {
					t.Fatalf("%s: %d update_failed alerts after a replay", step, len(open))
				}
				if !kc.importer && (after.class.ActiveVersion == nil || *after.class.ActiveVersion != int64(v1)) {
					t.Fatalf("%s: active version %v after a replay, want %d", step, after.class.ActiveVersion, v1)
				}
			}

			replay("replay on a clean class", take())

			// With a failure already on the row (a lower version, other bytes: the replay that does count), the same old bytes again neither add one nor
			// clear it.
			k.put(k.archive(kc.kind, v1-1000, kc.files(2), kc.signers...))
			k.tick()
			if st := k.db.class(kc.class); st.Failures != 1 || st.LastError != string(updates.CodeNotFresh) {
				t.Fatalf("setup: the lower version left the class row %+v, want one failure not_fresh", st)
			}
			replay("replay on a class with a failure", take())
		})
	}
}
