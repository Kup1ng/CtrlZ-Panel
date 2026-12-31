package hostops

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
)

// Tests that close the gaps a pre-verification of lane C3 found (T-354, T-360): each names the clause it holds and the mutation that fails it.

func (k *upKit) releasesDir() []string {
	k.t.Helper()
	ents, err := os.ReadDir(filepath.Join(k.tk.tree.Opt, "releases"))
	if err != nil {
		k.t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

// rewrite writes a changed copy of an archive and returns its path.
func rewrite(t *testing.T, path string, change func([]byte) []byte) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "mutated.ctrlz")
	if err := os.WriteFile(out, change(b), 0o644); err != nil {
		t.Fatal(err)
	}
	return out
}

// 13.4 item 5 faults and 10.4 step 1: a bundle with a wrong signature, a changed byte, an extra entry, another kind or an expired manifest
// is refused whole at the first step. Nothing is staged, no link moves, no node is asked, no state file or record is written.
// Mutation: passing another kind, a nil root or a `highest` of 0 to the reader in StageFile lets one of these rows through; a reader that
// stages before it verifies leaves a directory under releases/.
func TestUpgradeRefusesABadBundleBeforeChangingAnything(t *testing.T) {
	type row struct {
		name string
		make func(k *upKit) string
		// say is the reason the operator reads: the signature class of the reader and the hash, the shape and the kind each have their own.
		say string
	}
	const sig, hash, damaged, kind = "signature, the dates", "does not match its manifest", "damaged or holds a file", "not a panel release"
	files := func(k *upKit) map[string]string { return upFiles(k.tk, "26.12.0", "26.11.0", 178, true) }
	for _, tc := range []row{
		{"signed by a key outside the root", func(k *upKit) string {
			stranger := newInstallKit(t)
			return stranger.releaseArchiveAt(t, files(k), installNow.Add(-2*time.Hour), 1)
		}, sig},
		{"a byte of a file changed", func(k *upKit) string {
			return rewrite(t, k.archive, func(b []byte) []byte {
				i := bytes.Index(b, []byte(`"release"`))
				if i < 0 {
					t.Fatal("release.json is not in the archive in the clear")
				}
				c := append([]byte(nil), b...)
				c[i+3] ^= 0x01
				return c
			})
		}, hash},
		{"a byte of the signed manifest changed", func(k *upKit) string {
			return rewrite(t, k.archive, func(b []byte) []byte {
				c := append([]byte(nil), b...)
				c[512+len(c[512:])/8] ^= 0x01 // inside entry 1, the manifest, which follows the first header
				return c
			})
		}, "not a release archive"},
		{"an entry the manifest does not list", func(k *upKit) string {
			return rewrite(t, k.archive, func(b []byte) []byte {
				if len(b) < 1024 || !bytes.Equal(b[len(b)-1024:], make([]byte, 1024)) {
					t.Fatal("the archive does not end in two zero blocks")
				}
				var extra bytes.Buffer
				tw := tar.NewWriter(&extra)
				body := []byte("#!/bin/sh\n")
				if err := tw.WriteHeader(&tar.Header{Name: "scripts/evil.sh", Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}); err != nil {
					t.Fatal(err)
				}
				if _, err := tw.Write(body); err != nil {
					t.Fatal(err)
				}
				if err := tw.Flush(); err != nil {
					t.Fatal(err)
				}
				out := append([]byte(nil), b[:len(b)-1024]...)
				out = append(out, extra.Bytes()...)
				return append(out, make([]byte, 1024)...)
			})
		}, damaged},
		{"a bundle of another kind", func(k *upKit) string {
			return k.tk.k.kindArchiveAt(t, signv1.Kind_KIND_NODE, files(k), installNow.Add(-2*time.Hour), 1)
		}, kind},
		{"a manifest past its expiry", func(k *upKit) string {
			return k.tk.k.releaseArchiveAt(t, files(k), installNow.Add(-20*365*24*time.Hour), 1)
		}, sig},
		{"a file cut short", func(k *upKit) string {
			return rewrite(t, k.archive, func(b []byte) []byte { return b[:len(b)/2] })
		}, "not a release archive"},
	} {
		k := newUpKit(t)
		code := k.upgrade(UpgradeConfig{Archive: tc.make(k)})
		if code != UpgradeRefused || !strings.Contains(k.out.String(), "refused") || !strings.Contains(k.out.String(), tc.say) {
			t.Errorf("%s: exit %d, %q, want the reason %q", tc.name, code, k.out, tc.say)
		}
		if k.link() != "26.11.0" || k.versions().Panel != "26.11.0" || k.index("applyhost") >= 0 || k.index("raise") >= 0 || k.index("backup") >= 0 ||
			len(k.rec.runs) != 0 || k.state0() != nil || len(k.rec.notes) != 0 {
			t.Errorf("%s: something changed or was recorded (link %s, log %v)", tc.name, k.link(), k.log)
		}
		if got := k.releasesDir(); len(got) != 1 || got[0] != "26.11.0" {
			t.Errorf("%s: releases/ holds %v, want 26.11.0 alone", tc.name, got)
		}
	}
}

// 10.4 step 4 and 13.4: a tag held on this host with another image id is refused, as at install. The run ends before the link moves (exit 1,
// image_refused), nothing is applied, the nodes that were raised stay raised, and once the tag is clean the same command goes on to the end.
// Mutation: ignoring the answer of image-id loads the new image over the held tag; moving the link before the images leaves a moved link.
func TestUpgradeRefusesAHeldTagWithAnotherImage(t *testing.T) {
	k := newUpKit(t)
	k.imageHeld = "bbbb2222"
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeFailed {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	if k.link() != "26.11.0" || k.versions().Panel != "26.11.0" || k.index("applyhost") >= 0 || k.index("script ") >= 0 || k.index("compose load") >= 0 {
		t.Errorf("the host changed: link %s, log %v", k.link(), k.log)
	}
	r := k.lastRun()
	if r.State != opsrec.StateFailed || r.Detail["error"] != "image_refused" || fmt.Sprint(r.Detail["step_host"]) != "failed" || r.Detail["rolled_back"] == true {
		t.Errorf("the record is %+v", r.Detail)
	}
	if st := k.state0(); !st.Ended || st.SwitchedAt != "" || len(k.rec.notes) != 0 {
		t.Errorf("state %+v notes %v", st, k.rec.notes)
	}
	k.imageHeld = imageID
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK || k.link() != "26.12.0" {
		t.Fatalf("the second run: exit %d, link %s\n%s", code, k.link(), k.out)
	}
}

// 13.4 item 5: an applied_seq of 2^62 (an int64 that float64 cannot hold exactly) is read as it is. A node one below the head is not at the
// head; a float64 would call it so. The preflight refuses it, and step 6 only prints what it finds.
// Mutation: reading the listing into a float64 or a json.Number-less interface accepts the node one below the head.
func TestNodeListingKeepsAnInt64SequenceExactly(t *testing.T) {
	const head = int64(1) << 62
	out := fmt.Sprintf(`[{"id":"a","name":"a","slot":1,"status":"active","heartbeat_age_s":3,"applied_seq":%d,"head":%d},`+
		`{"id":"b","name":"b","slot":2,"status":"active","heartbeat_age_s":3,"applied_seq":%d,"head":%d}]`, head, head, head-1, head)
	ns, err := ComposeNodeAdmin{Compose: staticComposer(out)}.Nodes(context.Background())
	if err != nil || len(ns) != 2 {
		t.Fatalf("%v %v", ns, err)
	}
	if ns[0].AppliedSeq != ns[0].Head || ns[1].AppliedSeq == ns[1].Head || ns[0].AppliedSeq != head {
		t.Errorf("applied/head: %d/%d and %d/%d", ns[0].AppliedSeq, ns[0].Head, ns[1].AppliedSeq, ns[1].Head)
	}
}

type staticComposer string

func (s staticComposer) Do(context.Context, string, ...string) ([]byte, error) { return []byte(s), nil }

func TestUpgradePreflightRefusesANodeAtAnotherSequenceAndStep6OnlyPrintsIt(t *testing.T) {
	const big = int64(1) << 62
	k := newUpKit(t)
	k.fleet.nodes[0].AppliedSeq, k.fleet.nodes[0].Head = big-1, big
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeRefused || !strings.Contains(k.out.String(), "node_not_ready") {
		t.Fatalf("a node one below the head: exit %d, %q", code, k.out)
	}
	if k.link() != "26.11.0" || k.index("raise") >= 0 {
		t.Errorf("something changed: %v", k.log)
	}
	// After the stack is up a node that reports another sequence is a node the operator looks at: nothing here decides on it.
	k2 := newUpKit(t)
	k2.afterScript = func(verb, rel string) {
		if verb == "apps" && rel == "26.12.0" {
			k2.fleet.nodes[1].AppliedSeq, k2.fleet.nodes[1].Head = big, 5
		}
	}
	if code := k2.upgrade(UpgradeConfig{}); code != UpgradeOK || k2.link() != "26.12.0" {
		t.Fatalf("step 6 with a node at another sequence: exit %d\n%s", code, k2.out)
	}
}

// 10.4 step 2: a backup of one kind that fails after the preflight passed stops the run before anything is raised or moved, with the word
// no_backup (exit 1); the run is closed as failed and the command, run again with the fault gone, goes through (it makes fresh backups: a run
// that ended is never continued, only a killed one is).
// Mutation: ignoring the error of Backup, or running the nodes before the backups, fails the order and the word.
func TestUpgradeABackupThatFailsAfterAGoodPreflightStopsTheRun(t *testing.T) {
	for _, kind := range []opsrec.Kind{opsrec.KindBase, opsrec.KindClickHouse, opsrec.KindSecrets} {
		k := newUpKit(t)
		k.backupFail = map[opsrec.Kind]error{kind: errors.New("backup run ended with 2")}
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeFailed {
			t.Fatalf("%s: exit %d\n%s", kind, code, k.out)
		}
		if k.index("raise") >= 0 || k.index("applyhost") >= 0 || k.link() != "26.11.0" || k.index("note") >= 0 {
			t.Errorf("%s: the run went past the backup: %v", kind, k.log)
		}
		st := k.state0()
		if !st.Ended || st.State != "failed" || st.Error != "no_backup" || st.SwitchedAt != "" {
			t.Errorf("%s: state %+v", kind, st)
		}
		if r := k.lastRun(); r.State != opsrec.StateFailed || r.Detail["error"] != "no_backup" || fmt.Sprint(r.Detail["step_backup"]) != "failed" {
			t.Errorf("%s: record %+v", kind, r.Detail)
		}
		k.backupFail = nil
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK || k.link() != "26.12.0" {
			t.Errorf("%s: the run after the fix: exit %d\n%s", kind, code, k.out)
		}
	}
}

// 13.4 item 5: a release that does not start is rolled back "within 3 minutes". The time is counted from the stack coming up on the new
// release: 120 s of reads that never pass, then the previous release, which is healthy at its first read. With the real window and step.
// Mutation: a window of 300 s, or a rollback that waits before its own end test, takes more than 180 s.
func TestUpgradeFailingReleaseIsBackInThreeMinutes(t *testing.T) {
	k := newUpKit(t)
	k.env.Health.Within, k.env.Health.Every = 120*time.Second, 5*time.Second
	k.readyFails = func(link string) bool { return link == "26.12.0" }
	var up time.Time
	k.afterScript = func(verb, rel string) {
		if verb == "apps" && rel == "26.12.0" {
			up = k.fleet.now
		}
	}
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeRolledBack {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	if d := k.fleet.now.Sub(up); d < 120*time.Second || d >= 180*time.Second {
		t.Errorf("the previous release was back after %v, want at least the 120 s window and under 180 s", d)
	}
}

// 10.4 step 6: the new critical alerts are printed and decide nothing. One opened after the start of the run is printed (its kind and a
// count, never its params); one opened before it, and one that has been closed, are not; the exit code and the record are those of a run with
// no alert, and a database that cannot be read for them is told and no failure.
// Mutation: deciding on the alerts (a rollback or exit 7), printing the older one, or dropping the bound of the statement.
func TestHealthStepPrintsNewCriticalAlertsAndDecidesNothing(t *testing.T) {
	k := newUpKit(t)
	k.alerts = []fakeAlert{
		{kind: "hub_unreachable", opened: installNow.Add(time.Minute)},
		{kind: "hub_unreachable", opened: installNow.Add(2 * time.Minute)},
		{kind: "disk_full", opened: installNow.Add(-time.Hour)},
		{kind: "backup_stale", opened: installNow.Add(time.Minute), resolve: true},
		{kind: "Not A Kind", opened: installNow.Add(time.Minute)},
	}
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	out := k.out.String()
	if !strings.Contains(out, "alert opened since the start of this run: hub_unreachable (2)") || !strings.Contains(out, "run: ?") && !strings.Contains(out, ": ? (1)") {
		t.Errorf("the new alerts are not printed: %q", out)
	}
	if strings.Contains(out, "disk_full") || strings.Contains(out, "backup_stale") || strings.Contains(out, "Not A Kind") {
		t.Errorf("an old, closed or malformed alert was printed: %q", out)
	}
	if k.link() != "26.12.0" || k.lastRun().State != opsrec.StateOK || k.lastRun().Detail["rolled_back"] == true || k.index("note release.rolled_back") >= 0 {
		t.Errorf("the alerts decided something: link %s, %+v", k.link(), k.lastRun().Detail)
	}
	// No new alert, no line.
	quiet := newUpKit(t)
	quiet.alerts = []fakeAlert{{kind: "disk_full", opened: installNow.Add(-time.Minute)}}
	if code := quiet.upgrade(UpgradeConfig{}); code != UpgradeOK || strings.Contains(quiet.out.String(), "critical alert") {
		t.Errorf("exit %d, %q", code, quiet.out)
	}
	// The database cannot be asked: told, and the run is still good.
	broken := newUpKit(t)
	broken.env.PSQL = func(_ context.Context, q string) (string, error) {
		if strings.Contains(q, "ctrlz.alerts") {
			return "", &ExitError{Name: "sh", Code: 1}
		}
		return fmt.Sprintf("%d|%d\n", broken.minCode, 178), nil
	}
	if code := broken.upgrade(UpgradeConfig{}); code != UpgradeOK || !strings.Contains(broken.out.String(), "new critical alerts could not be read") {
		t.Errorf("exit %d, %q", code, broken.out)
	}
}
