package hostops

// The way back of `ctrlz adopt` (P7 panel conversion 10) on the model of windowRig: each step failing once, a Docker that is down or
// hangs, a record that is damaged or gone, and the putting back of one file.

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A try that fails in steps 3 to 7 ends with its error, leaves the panel closed and no result, and the next try, with the cause
// gone, brings the old panel (F12). Mutations: going on over a failed step; opening the gate at the end of a try that failed; a step
// that can not be run again over its own half.
func TestAdoptWayBackTriesAgain(t *testing.T) {
	cases := []struct {
		name, step string
		broken     string
		break_     func(h *windowRig)
		// again is what the host is given back before the second try.
		again func(h *windowRig)
	}{
		{name: "the old loader", step: "step 3", broken: "oldfirewall"},
		{name: "docker does not start", step: "step 4", broken: "dockerstart",
			break_: func(h *windowRig) { h.other[adoptDockerUnit].active = "inactive" }},
		{name: "docker does not answer", step: "step 5", break_: func(h *windowRig) { h.hung = true },
			again: func(*windowRig) {}},
		{name: "the old stack does not start", step: "step 7", broken: "oldup"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newWindowRig(t)
			before := h.hostFiles()
			h.failLate()
			h.broken = c.broken
			if c.break_ != nil {
				c.break_(h)
			}
			err, _ := h.wayBack(0)
			if err == nil || !strings.Contains(err.Error(), c.step) {
				t.Fatalf("the first try: %v", err)
			}
			if st := h.state(); st.Result != "" || st.FinishedAt != "" {
				t.Errorf("a failed try ended the run: %+v", st)
			}
			if h.guard.table == "" || !h.guard.bootRule() || !h.guard.enabled[AdoptBackUnit] {
				t.Error("a failed try opened the panel or dropped its way back")
			}
			h.broken = ""
			if c.again != nil {
				c.again(h)
			}
			h.back()
			h.wentBack(c.name, before)
		})
	}
}

// A call of Docker that ran into its limit leaves a mark, and the next try restarts Docker before it asks it anything; a Docker that
// is only down is started. Mutations: no mark, so a hung Docker is asked again for ever; a restart of a Docker that was not hung,
// which stops the old containers of a try that had started them.
func TestAdoptWayBackRestartsAHungDocker(t *testing.T) {
	h := newWindowRig(t)
	before := h.hostFiles()
	h.failLate()
	h.hung = true
	if err, _ := h.wayBack(0); err == nil {
		t.Fatal("a try against a hung Docker worked")
	}
	mark := filepath.Join(h.penv.Guard.Work, adoptDockerHung)
	if _, err := os.Lstat(mark); err != nil {
		t.Fatalf("no mark of the hung Docker: %v", err)
	}
	h.back()
	restart := slices.Index(h.window, "systemctl restart "+adoptDockerUnit)
	if restart < 0 || restart > slices.Index(h.window, "script pre-list whole") {
		t.Errorf("Docker was not restarted before it was asked:\n%s", strings.Join(h.window, "\n"))
	}
	if _, err := os.Lstat(mark); err == nil {
		t.Error("the mark stayed")
	}
	h.wentBack("hung", before)

	// Down and not hung: started, not restarted.
	h = newWindowRig(t)
	before = h.hostFiles()
	h.failLate()
	h.other[adoptDockerUnit].active, h.other[adoptDockerUnit].sub = "inactive", "dead"
	h.back()
	if !slices.Contains(h.window, "systemctl start "+adoptDockerUnit) || slices.Contains(h.window, "systemctl restart "+adoptDockerUnit) {
		t.Errorf("a Docker that was down:\n%s", strings.Join(h.window, "\n"))
	}
	h.wentBack("down", before)
}

// An old panel that is still red at the end is let in all the same, with the code that says so (10). Mutations: keeping the gate
// closed over it; writing the run's own code over it.
func TestAdoptWayBackLetsAnUnhealthyOldPanelIn(t *testing.T) {
	for _, broken := range []string{"oldhealth", "chrony"} {
		t.Run(broken, func(t *testing.T) {
			h := newWindowRig(t)
			before := h.hostFiles()
			h.failLate()
			h.broken = broken
			h.back()
			h.wentBack(broken, before)
			want := map[string]string{"oldhealth": adoptCodeOldUnhealthy, "chrony": "audit_broken"}[broken]
			if got := h.state().Code; got != want {
				t.Errorf("code %q, want %q", got, want)
			}
		})
	}
}

// The steps come in the order of 10: the gate and the old firewall before Docker is asked anything, the new stack down before a
// volume moves, the volumes back before the old stack starts, and the result before the gate opens. Mutation: any two the other way.
func TestAdoptWayBackOrder(t *testing.T) {
	h := newWindowRig(t)
	h.failLate()
	h.back()
	calls := h.window
	order := []string{
		"nft -f " + h.penv.Guard.gateFile(), "systemctl daemon-reload", "systemctl restart " + adoptFirewallService,
		"systemctl restart chrony.service", "script pre-list whole", "script new-down", "script put-back pgdata",
		"script put-back artifacts", "script pre-list whole", "script old-data", "script old-views", "script old-up",
		"script old-ready", "nft -f -", "systemctl enable --now " + adoptRenewTimer, "systemctl disable " + AdoptBackUnit,
	}
	last := -1
	for _, want := range order {
		i := slices.IndexFunc(calls[last+1:], func(c string) bool { return strings.HasPrefix(c, want) })
		if i < 0 {
			t.Fatalf("no %q after call %d of\n%s", want, last, strings.Join(calls, "\n"))
		}
		last += 1 + i
	}
	for _, place := range adoptPlaces() {
		if !slices.Contains(calls, "script put-back "+place) {
			t.Errorf("%s was not put back", place)
		}
	}
}

// A list of step 5 that missed one original, as a single failed look at a volume once gave, must not end the run: the old panel would
// start on the copy that the release has changed, under a record that says all is back. Mutation: no second look at the disk at the
// end of step 6.
func TestAdoptWayBackLooksAgainAfterTheVolumes(t *testing.T) {
	h := newWindowRig(t)
	before := h.hostFiles()
	h.failLate()
	h.shortLists = 1
	err, _ := h.wayBack(0)
	if err == nil || !strings.Contains(err.Error(), "step 6") || !strings.Contains(err.Error(), adoptPlaces()[0]) {
		t.Fatalf("a try whose list was short: %v", err)
	}
	if st := h.state(); st.Result != "" || h.oldContainers || h.guard.table == "" || len(h.aside()) != 1 {
		t.Errorf("after it: %+v, the old stack %v, still renamed %v", st, h.oldContainers, h.aside())
	}
	h.back()
	h.wentBack("a short list", before)
}

// A run cut inside the window's migrate-analytics leaves a view of ClickHouse dropped and not made again (F23): the way back makes
// it with the stores alone up, before an app of the old panel writes. A repair that fails does not hold the old panel back.
// Mutations: no look at the views; a look after the apps started; a failed repair that fails the try.
func TestAdoptWayBackMakesAMissingView(t *testing.T) {
	for broken, want := range map[string]int{"": 5, "oldviews": 4, "olddata": 4} {
		t.Run("broken "+broken, func(t *testing.T) {
			h := newWindowRig(t)
			before := h.hostFiles()
			h.start()
			h.broken = "viewcut"
			if err, _ := h.job(0); err == nil || h.views != 4 {
				t.Fatalf("the run: %v, %d views", err, h.views)
			}
			h.broken = broken
			h.back()
			h.broken = ""
			at := func(verb string) int {
				return slices.IndexFunc(h.window, func(c string) bool { return strings.HasPrefix(c, "script "+verb) })
			}
			data, views, up := at("old-data"), at("old-views"), at("old-up")
			if data < 0 || views < data || up < views {
				t.Errorf("stores %d, views %d, apps %d:\n%s", data, views, up, strings.Join(h.window, "\n"))
			}
			if h.views != want {
				t.Errorf("%d views, want %d", h.views, want)
			}
			h.wentBack("viewcut "+broken, before)
		})
	}
}

// What goes into ClickHouse on the way back is the Up section of the view migrations alone: drops and creates of views, and no word
// of another section. Mutation: the whole file, whose Down section puts the old views back over the new ones.
func TestAdoptViewsSQL(t *testing.T) {
	sql, err := adoptViewsSQL()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sql, "goose") || strings.Count(sql, "DROP VIEW IF EXISTS ctrlz.mv_") != 4 ||
		strings.Count(sql, "CREATE MATERIALIZED VIEW IF NOT EXISTS ctrlz.mv_") != 4 || strings.Contains(sql, "DROP TABLE") {
		t.Errorf("the statements:\n%s", sql)
	}
}

// A damaged or missing adopt.json with the boot rule still there: nobody has been let in, so the way back runs by the names on the
// disk and records its end. Without the rule nothing is moved (F19). Mutations: going back without the rule; leaving the run
// without a record with it.
func TestAdoptWayBackWithoutItsRecord(t *testing.T) {
	for _, c := range []struct {
		name   string
		break_ func(file string) error
	}{
		{"damaged", func(f string) error { return os.WriteFile(f, []byte("{"), 0o600) }},
		{"gone", os.Remove},
	} {
		t.Run(c.name+" with the rule", func(t *testing.T) {
			h := newWindowRig(t)
			before := h.hostFiles()
			h.failLate()
			run := h.state().Run
			if err := c.break_(h.wenv.store().Path()); err != nil {
				t.Fatal(err)
			}
			h.back()
			h.wentBack(c.name, before)
			if st := h.state(); st.Run != run || st.Code != adoptCodeInterrupted || st.Release != "26.12.1" {
				t.Errorf("the record written anew: %+v, the run was %s", st, run)
			}
		})
		t.Run(c.name+" without the rule", func(t *testing.T) {
			h := newWindowRig(t)
			h.failLate()
			if err := c.break_(h.wenv.store().Path()); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(h.penv.Guard.bootRuleFile()); err != nil {
				t.Fatal(err)
			}
			h.back()
			if h.oldContainers || !h.newApps || len(h.aside()) != len(adoptPlaces()) || slices.ContainsFunc(h.window,
				func(c string) bool {
					return strings.HasPrefix(c, "script new-down") || strings.HasPrefix(c, "script old-up")
				}) {
				t.Errorf("moved without a record and without the rule:\n%s", strings.Join(h.window, "\n"))
			}
		})
	}
}

// A file that is there as it was is not written, and one that differs is replaced by a second name of its copy, so no byte of the
// disk is taken: a full disk is one of the reasons the way back runs, and it frees nothing before step 6. Mutations: writing every
// file again; copying the bytes instead of linking the copy; using the copy up, so a later try has none.
func TestAdoptPutsAFileBackWithoutWriting(t *testing.T) {
	work, target := t.TempDir(), filepath.Join(t.TempDir(), "firewall.nft")
	saved := filepath.Join(work, adoptFilesDir, "1")
	writeAt(t, saved, "old\n")
	b := &adoptBack{env: AdoptWindowEnv{Chown: func(string, int, int) error { return nil }}}
	b.env.Guard.Work = work
	fi, err := os.Lstat(saved)
	if err != nil {
		t.Fatal(err)
	}
	e := adoptFileEntry{Path: target, Kind: "file", Mode: uint32(fi.Mode().Perm()), Copy: "1"}
	uid, gid, _ := ownerOf(fi)
	e.UID, e.GID = uid, gid
	same := func() bool {
		a, err1 := os.Stat(saved)
		c, err2 := os.Stat(target)
		return err1 == nil && err2 == nil && os.SameFile(a, c)
	}
	read := func() string {
		got, err := os.ReadFile(target)
		if err != nil {
			t.Fatal(err)
		}
		return string(got)
	}

	writeAt(t, target, "old\n")
	if err := os.Chmod(target, fi.Mode().Perm()); err != nil {
		t.Fatal(err)
	}
	if err := b.putBack(e); err != nil {
		t.Fatal(err)
	}
	if same() {
		t.Error("a file that was there as it was is replaced")
	}
	writeAt(t, target, "the release's\n")
	for try := range 2 {
		if err := b.putBack(e); err != nil {
			t.Fatal(err)
		}
		if read() != "old\n" || !same() {
			t.Errorf("try %d: %q, a second name of the copy %v", try, read(), same())
		}
	}
	// A link where a file was is taken away, not written through.
	other := filepath.Join(t.TempDir(), "other")
	writeAt(t, other, "not ours\n")
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, target); err != nil {
		t.Skipf("no links here: %v", err)
	}
	if err := b.putBack(e); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(other); err != nil || string(got) != "not ours\n" || read() != "old\n" {
		t.Errorf("through the link: %q %v, the target %q", got, err, read())
	}
}

// A drop-in and a backup of a unit are no units: systemd refuses to stop them, which would repeat the way back for ever.
func TestAdoptIsUnit(t *testing.T) {
	for name, want := range map[string]bool{
		"ctrlz-firewall.path": true, "ctrlz-backup-wal.timer": true, "ctrlz-panel.service": true,
		"docker.service.d/ctrlz-firewall.conf": false, "ctrlz-firewall.service.bak": false, "ctrlz-firewall.conf": false,
	} {
		if got := adoptIsUnit(name); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// The old loader's own rule of a table that lets SSH in, in the forms nft prints it. Mutation: a rule read stricter than the loader
// reads it, which repeats the way back for ever over a firewall that is loaded.
func TestAdoptOldSSHRule(t *testing.T) {
	for line, want := range map[string]bool{
		`iifname { "eth0", "ens7" } tcp dport { 22, 80, 443 } accept`: true,
		`tcp dport 22 accept`: true,
		`tcp dport 22 ct state new limit rate 10/second accept`: true,
		`tcp dport { 80, 443 } accept`:                          false,
		`tcp dport 2222 accept`:                                 false,
		`udp dport 123 accept`:                                  false,
	} {
		if got := adoptOldSSH.MatchString("\t\t" + line + "\n\t}\n"); got != want {
			t.Errorf("%q: %v", line, got)
		}
	}
}

// What a way back left is named by `status` and nothing else is; after it the run reads as reverted.
func TestAdoptStatusNamesWhatIsLeft(t *testing.T) {
	h := newWindowRig(t)
	h.failLate()
	h.back()
	s, err := ReadAdoptStatus(context.Background(), h.wenv)
	if err != nil || s.Exit() != AdoptStatusReverted {
		t.Fatalf("status: %d, %v", s.Exit(), err)
	}
	var out strings.Builder
	s.Print(&out, h.penv.Guard.Tool())
	for _, want := range []string{
		filepath.Join(h.env.Paths.Opt, "releases", "26.12.1"), h.penv.Guard.Tool(), h.penv.Guard.unit(AdoptBackUnit),
		h.penv.Guard.Tool() + " adopt cleanup",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("status does not name %s:\n%s", want, out.String())
		}
	}
}
