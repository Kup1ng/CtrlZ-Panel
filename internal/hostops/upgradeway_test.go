package hostops

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// A stray or changed file in the release in use closes the way back (not_kept). The preflight says so while the file can still be
// repaired, names it, and asks as it does for a closing min_version (p7-admin-ops 10.12.4).
// Mutations: no VerifyKept in checkWayBack; the run goes on without an answer; the files are asked for under --nodes-only; they are
// hashed, and a second question asked, although min_version has closed the way already.
func TestUpgradeCutNetPreflightNamesAChangedFileOfTheReleaseInUse(t *testing.T) {
	const stray = "deploy/compose/.docker-compose.yml.swp"
	inUse := func(k *upKit, rel string) string {
		return filepath.Join(k.tk.tree.Opt, "releases", "26.11.0", filepath.FromSlash(rel))
	}
	damaged := func(t *testing.T, minVersion uint64) *upKit {
		k := newUpKitMin(t, minVersion)
		writeAt(t, inUse(k, stray), "swap")
		return k
	}
	refused := func(t *testing.T, k *upKit, code int, word, file string) {
		t.Helper()
		if code != UpgradeRefused || !strings.Contains(k.out.String(), word) || !strings.Contains(k.out.String(), file) {
			t.Fatalf("exit %d\n%s", code, k.out)
		}
		if _, err := k.tk.tree.Read("26.12.0"); err == nil || k.link() != "26.11.0" || k.state0() != nil || k.index("backup") >= 0 || len(k.fleet.raises) != 0 {
			t.Errorf("a refused preflight changed something: %v", k.log)
		}
	}
	t.Run("declined", func(t *testing.T) {
		k := damaged(t, 1)
		asked := 0
		k.env.Confirm = func(string) (bool, error) { asked++; return false, nil }
		refused(t, k, k.upgrade(UpgradeConfig{}), "refused (not_kept_not_confirmed)", stray)
		if asked != 1 {
			t.Errorf("asked %d times", asked)
		}
	})
	t.Run("no way to ask", func(t *testing.T) {
		k := damaged(t, 1)
		refused(t, k, k.upgrade(UpgradeConfig{}), "refused (not_kept_not_confirmed)", stray)
	})
	t.Run("a changed file is named too", func(t *testing.T) {
		k := newUpKit(t)
		writeAt(t, inUse(k, "host/ctrlz-host"), "changed")
		refused(t, k, k.upgrade(UpgradeConfig{}), "refused (not_kept_not_confirmed)", "host/ctrlz-host")
	})
	t.Run("a changed file is not taken for a changed root", func(t *testing.T) {
		k := damaged(t, 1)
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeRefused || strings.Contains(k.out.String(), "root key") || !strings.Contains(k.out.String(), "repair or remove the file named above") {
			t.Fatalf("exit %d\n%s", code, k.out)
		}
	})
	t.Run("yes", func(t *testing.T) {
		k := damaged(t, 1)
		if code := k.upgrade(UpgradeConfig{Yes: true}); code != UpgradeOK || !strings.Contains(k.out.String(), stray) {
			t.Fatalf("exit %d\n%s", code, k.out)
		}
	})
	t.Run("accepted", func(t *testing.T) {
		k := damaged(t, 1)
		k.env.Confirm = func(string) (bool, error) { return true, nil }
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK || !strings.Contains(k.out.String(), stray) {
			t.Fatalf("exit %d\n%s", code, k.out)
		}
	})
	t.Run("what was said comes true", func(t *testing.T) {
		k := damaged(t, 1)
		k.readyFails = func(cur string) bool { return cur == "26.12.0" }
		code := k.upgrade(UpgradeConfig{Yes: true})
		if st := k.state0(); code != UpgradeWayBackClosed || st.Rollback != "not_kept" || k.link() != "26.12.0" {
			t.Fatalf("exit %d, state %+v, link %s\n%s", code, st, k.link(), k.out)
		}
	})
	t.Run("nodes only moves no panel and asks nothing", func(t *testing.T) {
		k := damaged(t, 1)
		if code := k.upgrade(UpgradeConfig{NodesOnly: true}); code != UpgradeOK || strings.Contains(k.out.String(), stray) {
			t.Fatalf("exit %d\n%s", code, k.out)
		}
	})
	t.Run("one question when min_version closes the way", func(t *testing.T) {
		k := damaged(t, versionBelow())
		asked := 0
		k.env.Confirm = func(string) (bool, error) { asked++; return true, nil }
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK || asked != 1 || strings.Contains(k.out.String(), stray) {
			t.Fatalf("exit %d, asked %d\n%s", code, asked, k.out)
		}
	})
	// After a change of root key 1 or 2 the release in use verifies no more, with no file changed: the lines must not send the
	// operator to look for one. Mutation: the signature case worded like a changed file.
	t.Run("a release signed under an earlier root", func(t *testing.T) {
		k := newUpKit(t)
		other, err := trust.DecodeRoot(newInstallKit(t).rootBytes)
		if err != nil {
			t.Fatal(err)
		}
		k.env.Tree.NoSignature, k.env.Tree.Root = false, other
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeRefused {
			t.Fatalf("exit %d\n%s", code, k.out)
		}
		out := k.out.String()
		if !strings.Contains(out, "refused (not_kept_not_confirmed)") || !strings.Contains(out, "If you replaced root key 1 or 2") || strings.Contains(out, "repair or remove the file named above") {
			t.Fatalf("\n%s", out)
		}
	})
	t.Run("a release as it was signed asks nothing", func(t *testing.T) {
		k := newUpKit(t)
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK || strings.Contains(k.out.String(), "not the ones that were signed") {
			t.Fatalf("exit %d\n%s", code, k.out)
		}
	})
}

// cutAfterTheFloor is an upgrade whose new release forbids the release in use, killed after versions.json took that floor, with
// upgrade.json as a kill between that write and the end of step host leaves it: the step is still running and runs again.
func cutAfterTheFloor(t *testing.T) *upKit {
	t.Helper()
	floor := versionBelow()
	k := newUpKitMin(t, floor)
	k.env.Rec = cutRec{k.env.Rec, k}
	k.killIf = func(w string) bool { return w == "record" && k.versions().MinVersion == floor }
	func() {
		defer func() {
			if r := recover(); r != errKilled {
				t.Fatalf("the run was not cut: %v\n%s", r, k.out)
			}
		}()
		k.upgrade(UpgradeConfig{Yes: true})
	}()
	k.killIf = nil
	st := k.state0()
	st.SetStep(opsrec.StepHost, opsrec.StepRunning)
	if err := k.st.Write(st); err != nil {
		t.Fatal(err)
	}
	k.out.Reset()
	return k
}

// A failure in step host puts only the link back, and that way asks the floor of versions.json too (p7-admin-ops 10.12.5): below it
// nothing is switched and the run ends as every closed way back does.
// Mutations: the link goes back without asking; an unreadable versions.json counts as no floor; the floor of the new release is asked
// although it was never recorded; a link that names the earlier release already is refused.
func TestUpgradeCutNetLinkStaysAboveTheRecordedFloor(t *testing.T) {
	closed := func(t *testing.T, k *upKit, code int, say string) {
		t.Helper()
		st := k.state0()
		if code != UpgradeWayBackClosed || k.link() != "26.12.0" || !st.Ended || st.State != "failed" || st.RolledBack || st.Rollback != "below_min_version" {
			t.Fatalf("exit %d, link %s, state %+v\n%s", code, k.link(), st, k.out)
		}
		if !st.NoteWritten(EventReleaseUpgraded) || st.NoteWritten(EventReleaseRolledBack) {
			t.Errorf("notes %v", st.Notes)
		}
		// Mutation: saying what runs as though the server had not restarted, which after a power loss names the wrong release.
		for _, want := range []string{"(min_version)", "services of release 26.11.0 still run", say, "if the server has restarted since the switch, release 26.12.0 is what runs"} {
			if !strings.Contains(k.out.String(), want) {
				t.Errorf("%q is not in\n%s", want, k.out)
			}
		}
		for _, l := range k.log {
			if strings.HasPrefix(l, "script stop-apps") || strings.HasPrefix(l, "script apps") {
				t.Errorf("a stack verb ran: %q", l)
			}
		}
	}
	t.Run("a repeated step host that fails", func(t *testing.T) {
		k := cutAfterTheFloor(t)
		k.failScript = map[string]error{"gen-secrets": errors.New("no")}
		closed(t, k, k.upgrade(UpgradeConfig{Yes: true}), "starts release 26.12.0")
		if v := k.versions(); v.Panel != "26.12.0" {
			t.Errorf("versions.json %+v", v)
		}
	})
	t.Run("versions.json cannot be read", func(t *testing.T) {
		k := cutAfterTheFloor(t)
		writeAt(t, filepath.Join(k.tk.tree.Trust, trust.VersionsFile), "{")
		closed(t, k, k.upgrade(UpgradeConfig{Yes: true}), "starts release 26.12.0")
	})
	t.Run("the new release no longer verifies", func(t *testing.T) {
		k := cutAfterTheFloor(t)
		j := withUnitKit(k)
		j.handOver(UpgradeConfig{Yes: true})
		j.killIf = func(w string) bool { return strings.HasPrefix(w, "gen-secrets") }
		if code := j.job(); code != killedTry {
			t.Fatalf("exit %d\n%s", code, j.out)
		}
		j.killIf = nil
		changed := filepath.Join(k.tk.tree.Opt, "releases", "26.12.0", "images", "panel.tar")
		if err := os.WriteFile(changed, []byte("changed"), 0o644); err != nil {
			t.Fatal(err)
		}
		j.playSystemd()
		closed(t, k, j.state0().Exit, "repair them before")
	})
	// After a restart of the server the unit of the panel has started the release the link names, so the way back is judged as for a stack
	// that moved, and nothing claims that the services of the earlier release still run.
	t.Run("the server restarted since the switch", func(t *testing.T) {
		k := cutAfterTheFloor(t)
		k.env.BootID = func() string { return "boot-2" }
		k.failScript = map[string]error{"gen-secrets": errors.New("no")}
		code := k.upgrade(UpgradeConfig{Yes: true})
		out := k.out.String()
		if code != UpgradeWayBackClosed || k.link() != "26.12.0" || !strings.Contains(out, "(min_version)") || strings.Contains(out, "still run") {
			t.Fatalf("exit %d, link %s\n%s", code, k.link(), out)
		}
	})
	t.Run("the floor was never recorded", func(t *testing.T) {
		k := newUpKitMin(t, versionBelow())
		set := k.env.Tree.SetLink
		if set == nil {
			set = setLink
		}
		k.env.Tree.SetLink = func(link, target string) error {
			if strings.HasSuffix(filepath.ToSlash(target), "/26.12.0") {
				return errors.New("the link cannot be moved")
			}
			return set(link, target)
		}
		if code := k.upgrade(UpgradeConfig{Yes: true}); code != UpgradeRolledBack || k.link() != "26.11.0" {
			t.Fatalf("exit %d, link %s\n%s", code, k.link(), k.out)
		}
	})
	// The link has moved and the floor of the new release is not on disk: nothing forbids the way back.
	// Mutation: the floor of the run's release asked although it was never recorded leaves the link on the new release.
	t.Run("versions.json could not be written", func(t *testing.T) {
		k := newUpKitMin(t, versionBelow())
		set := k.env.Tree.SetLink
		if set == nil {
			set = setLink
		}
		k.env.Tree.SetLink = func(link, target string) error {
			if err := set(link, target); err != nil || !strings.HasSuffix(filepath.ToSlash(target), "/26.12.0") {
				return err
			}
			// Gone with the move of the link: what is read after it holds no floor, and nothing can be written.
			return os.RemoveAll(k.tk.tree.Trust)
		}
		code := k.upgrade(UpgradeConfig{Yes: true})
		if code != UpgradeFailed || k.link() != "26.11.0" || !strings.Contains(k.out.String(), "the link and versions.json go back") {
			t.Fatalf("exit %d, link %s\n%s", code, k.link(), k.out)
		}
	})
	t.Run("the link names the earlier release already", func(t *testing.T) {
		k := cutAfterTheFloor(t)
		// The rename of the link was lost with the power.
		if err := k.tk.tree.Switch("26.11.0"); err != nil {
			t.Fatal(err)
		}
		k.failScript = map[string]error{"gen-secrets": errors.New("no")}
		if code := k.upgrade(UpgradeConfig{Yes: true}); code != UpgradeRolledBack || k.link() != "26.11.0" || strings.Contains(k.out.String(), "starts release 26.12.0") {
			t.Fatalf("exit %d, link %s\n%s", code, k.link(), k.out)
		}
	})
}

// afterSwitch is the fleet of a kit whose listing a test rewrites from the moment the apps of the new release are up; read counts from 1.
type afterSwitch struct {
	*upFleet
	up    *bool
	reads *int
	edit  func(read int, ns []NodeInfo) error
}

func (a afterSwitch) Nodes(ctx context.Context) ([]NodeInfo, error) {
	ns, err := a.upFleet.Nodes(ctx)
	if err != nil || !*a.up {
		return ns, err
	}
	*a.reads++
	return ns, a.edit(*a.reads, ns)
}

// A node is heard again only with its next heartbeat after the panel restarted, so step 6 waits for it, two minutes at most, before it
// calls one not back (p7-admin-ops 10.12.6). Isolation is not that: under a cut no node is called so, and one line says that nothing has
// checked resolving.
// Mutations: one read at once; a failed read ends the wait; an isolated node counts as not back; no bound, or one of one read; a row
// written before the restart, still under 60 s old, counted as heard; no closing line under a cut, or one beside a witness; nothing said
// of a node whose dns is silent beside a witness.
func TestUpgradeCutNetStep6WaitsForTheNodes(t *testing.T) {
	old := int64(300)
	silentUntil := func(read int) func(int, []NodeInfo) error {
		return func(n int, ns []NodeInfo) error {
			if n < read {
				ns[1].HeartbeatAgeS = &old
			}
			return nil
		}
	}
	for _, c := range []struct {
		name    string
		edit    func(read int, ns []NodeInfo) error
		reads   int
		say     string
		notSays []string
	}{
		{"heard at the fourth read", silentUntil(4), 4, "", []string{"is not back", "cannot resolve while", "could not be read"}},
		{"never heard", silentUntil(1 << 30), 25, "node node-b (node-b) is not back on the hub yet", []string{"node node-a (node-a) is not back"}},
		{"the listing fails at first", func(n int, _ []NodeInfo) error {
			if n < 3 {
				return errors.New("the admin container is starting")
			}
			return nil
		}, 3, "", []string{"is not back", "could not be read"}},
		{"the listing never comes", func(int, []NodeInfo) error { return errors.New("no") }, 25, "the nodes could not be read", []string{"is not back"}},
		{"a row written before the restart", func(n int, ns []NodeInfo) error {
			before := int64(40 + 5*(n-1))
			ns[1].HeartbeatAgeS = &before
			return nil
		}, 25, "node node-b (node-b) is not back on the hub yet", []string{"node node-a (node-a) is not back"}},
		{"one node isolated alone", func(_ int, ns []NodeInfo) error { isolate(ns, "node-b"); return nil }, 2,
			"node node-b (node-b) is back and cannot resolve while node node-a does", []string{"is not back", "nothing has checked"}},
		{"one dns silent", func(_ int, ns []NodeInfo) error { noPath(&ns[1]); return nil }, 2,
			"node node-b (node-b) is back and reports no working resolve path", []string{"is not back", "nothing has checked"}},
		{"a cut", func(_ int, ns []NodeInfo) error { isolate(ns); return nil }, 2,
			"nothing has checked resolving on the new bundle of node(s) node-a (node-a), node-b (node-b), node-c (node-c):",
			[]string{"is not back", "cannot resolve while", "reports no working resolve path"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			k := newUpKit(t)
			up, reads := false, 0
			k.env.Admin = afterSwitch{upFleet: k.fleet, up: &up, reads: &reads, edit: c.edit}
			k.afterScript = func(verb, rel string) {
				if verb == "apps" && rel == "26.12.0" {
					up = true
				}
			}
			if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
				t.Fatalf("exit %d\n%s", code, k.out)
			}
			if reads != c.reads || c.say != "" && !strings.Contains(k.out.String(), c.say) {
				t.Errorf("%d reads, want %d and %q\n%s", reads, c.reads, c.say, k.out)
			}
			for _, not := range c.notSays {
				if strings.Contains(k.out.String(), not) {
					t.Errorf("%q is in\n%s", not, k.out)
				}
			}
		})
	}
}
