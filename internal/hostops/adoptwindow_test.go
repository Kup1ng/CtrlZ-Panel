package hostops

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostfw"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/adoptscript"
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
)

// windowRig is prepRig's host, on which `prepare` has run, with a model of what the run changes: the guard's units and gate (the
// model of the guard's own tests), the other units, the old and the new stack and the verbs of the three scripts.
//
// The model of the verbs is this test's own. That the verbs of host-adopt.sh do what it says is TestHostAdoptScriptWindowVerbs and
// TestHostAdoptScriptWayBackVerbs of internal/lint (the calls, against a stub docker) and the adopt-* checks of
// scripts/adoptlab/old-layout.sh (a real docker).
type windowRig struct {
	*prepRig
	wenv  AdoptWindowEnv
	guard *adoptHost

	// The stacks: the containers of the old project and whether what writes there runs, and the release's stores and applications.
	oldContainers, oldWrites bool
	newData, newApps         bool
	// stores is the old stack's four stores running, and views how many views ClickHouse has of its five.
	stores bool
	views  int
	// panelTable is the release's firewall, oldTable the hand-made one, which has a table inet ctrlz_panel of its own too.
	panelTable, oldTable bool
	other                map[string]*modelUnit
	// hung is a Docker that answers no call until it is restarted.
	hung bool
	// shortLists is how many lists of pre-list still leave out their first place, as one failed look at a volume would.
	shortLists int

	// broken names the one thing a case breaks.
	broken   string
	events   []string
	recorded []string
	removed  []string // the image names that were taken away
	window   []string // the outside calls of the run
}

type modelUnit struct {
	enabled     string // enabled, disabled or masked
	active, sub string
	result      string
	started     time.Duration
}

var errBroken = errors.New("broken for this case")

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func newWindowRig(t *testing.T) *windowRig {
	t.Helper()
	h := &windowRig{prepRig: newPrepRig(t), oldContainers: true, oldWrites: true, oldTable: true, stores: true, views: 5}
	root := h.root
	at := func(p ...string) string { return filepath.Join(append([]string{root}, p...)...) }
	// The release has the units the takeover installs.
	for name, text := range map[string]string{
		"ctrlz-firewall.service": "[Service]\nType=oneshot\n", "ctrlz-firewall.path": "[Path]\n", "ctrlz-firewall.timer": "[Timer]\n",
		"ctrlz-firewall-boot.service": "[Service]\n", "ctrlz-panel.service": "[Service]\n",
		"ctrlz-backup-wal.service": "[Service]\n", "ctrlz-backup-wal.timer": "[Timer]\n",
		"docker.service.d/ctrlz-firewall.conf": "[Service]\nExecStartPre=/usr/local/sbin/ctrlz firewall apply\n",
	} {
		h.files["host/units/"+name] = text
	}
	h.archive = h.kit.panelArchive(t, h.files)
	h.prepared(t, "prepare", h.prepare(""))
	h.log, h.ticks = nil, 0

	// The hand-made host layer that the run copies and replaces.
	writeAt(t, at("etc-nftables.conf"), "include \"/etc/ctrlz/firewall.nft\"\n")
	for _, name := range []string{"ctrlz-firewall.service", "ctrlz-firewall.timer", "ctrlz-firewall-check.service",
		"ctrlz-firewall-boot.service", "docker.service.d/ctrlz-firewall.conf", adoptRenewTimer} {
		writeAt(t, filepath.Join(h.penv.Guard.SystemdDir, filepath.FromSlash(name)), "old "+name+"\n")
	}
	writeAt(t, at("sbin", "ctrlz-firewall-check"), "old check\n")
	writeAt(t, at("lib", "fw-load"), "old loader\n")
	writeAt(t, at("lib", "firewall-fallback.nft"), "old fallback\n")
	writeAt(t, at("etc-group"), "root:x:0:\n_chrony:x:123:\n")
	writeAt(t, filepath.Join(h.penv.Guard.SystemdDir, "chrony.service.d", "nts.conf"),
		"[Service]\nExecStartPost=/usr/bin/touch "+filepath.ToSlash(h.env.Paths.Opt)+"/deploy/chrony/nts-mark/.chrony-started\n")
	writeAt(t, at("chrony", "nodes.d", "test-node-9.conf"), "allow 198.51.100.101\n")
	h.other = map[string]*modelUnit{
		// RemainAfterExit: the hand-made service is active for ever, and a start of it does nothing.
		"ctrlz-firewall.service":       {enabled: "enabled", active: "active", sub: "exited", result: "success"},
		"ctrlz-firewall.timer":         {enabled: "enabled", active: "active", sub: "waiting"},
		"ctrlz-firewall-check.service": {enabled: "disabled", active: "inactive", sub: "dead"},
		"ctrlz-firewall-boot.service":  {enabled: "enabled", active: "active", sub: "exited"},
		adoptRenewTimer:                {enabled: "enabled", active: "active", sub: "waiting"},
		"nftables.service":             {enabled: "masked", active: "inactive", sub: "dead"},
		"chrony.service":               {enabled: "enabled", active: "active", sub: "running"},
		adoptDockerUnit:                {enabled: "enabled", active: "active", sub: "running"},
	}

	var mu sync.Mutex
	h.guard = &adoptHost{t: t, loaded: map[string]bool{}, enabled: map[string]bool{}, dockerUp: true, now: 5000 * time.Second}
	penv := h.penv
	penv.Run = h
	penv.Uptime = func() (time.Duration, error) { return h.guard.now, nil }
	h.wenv = AdoptWindowEnv{
		AdoptPrepareEnv: penv,
		Script:          h,
		Compose:         func(string) Composer { return windowCompose{h} },
		Rec:             h,
		Chown:           func(string, int, int) error { return nil },
		WebCert: func(_ context.Context, host string) ([]byte, error) {
			text := "certificate of " + host
			if h.broken == "nocert" {
				return nil, errBroken
			}
			if h.broken == "webcert" && h.newApps {
				text += ", another"
			}
			sum := sha256.Sum256([]byte(text))
			return sum[:], nil
		},
		HubChain: h.hubChain,
		GET:      func(context.Context, string) (int, error) { return 200, nil },
		HubSPKI: func(context.Context) ([]byte, error) {
			return base64.StdEncoding.DecodeString(strings.TrimSpace(h.out["hub-pin"]))
		},
		Sleep: func(ctx context.Context, d time.Duration) error { h.now = h.now.Add(d); return ctx.Err() },
		storeLock: func(context.Context) (func(), error) {
			mu.Lock()
			return mu.Unlock, nil
		},
	}
	h.guard.g = AdoptGuard{Paths: h.penv.Guard, Run: h.guard, State: h.wenv.store(), uptime: penv.Uptime}
	// What prepare wrote is loaded.
	h.guard.reload()
	return h
}

// hubChain is a leaf of the node CA that the rig's secrets hold, for the hub host of the settings.
func (h *windowRig) hubChain(context.Context) ([]*x509.Certificate, error) {
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(h.env.Paths.Opt, "secrets", name))
		if err != nil {
			h.t.Fatal(err)
		}
		block, _ := pem.Decode(b)
		return block.Bytes
	}
	key, err := x509.ParsePKCS8PrivateKey(read("node_ca_key"))
	if err != nil {
		h.t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(read("node_ca_pem"))
	if err != nil {
		h.t.Fatal(err)
	}
	leaf, _ := ecPEM(h.t)
	name := "localhost"
	if h.broken == "hubchain" {
		name = "other.invalid"
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{name}, NotBefore: installNow.Add(-time.Hour),
		NotAfter: installNow.AddDate(1, 0, 0), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &leaf.PublicKey, key.(*ecdsa.PrivateKey))
	if err != nil {
		h.t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		h.t.Fatal(err)
	}
	return []*x509.Certificate{c}, nil
}

func (h *windowRig) Record(context.Context, opsrec.Record) error {
	h.recorded = append(h.recorded, "record")
	return nil
}

func (h *windowRig) NoteErr(_ context.Context, event string, fields map[string]string) error {
	if h.broken == "note" {
		return errBroken
	}
	h.events = append(h.events, event+" "+fields["from"]+" "+fields["to"])
	return nil
}

// volumeDir is where the data of a place stands on the rig; the original is renamed to it with adoptPreSuffix.
func (h *windowRig) volumeDir(place string) string {
	dir := filepath.Join(h.root, "volumes", "ctrlz_"+place, "_data")
	if place == "pgdata" {
		dir = filepath.Join(dir, "18", "docker")
	}
	return dir
}

// aside lists the places whose original stands renamed.
func (h *windowRig) aside() []string {
	var out []string
	for _, p := range adoptPlaces() {
		if _, err := os.Lstat(h.volumeDir(p) + adoptPreSuffix); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// hostFiles are the files and links of the rig's host, without what a run may leave behind: its record and its work directory, the
// release it unpacked and the units of adopt.
func (h *windowRig) hostFiles() map[string]string {
	h.t.Helper()
	skip := []string{h.penv.Guard.Work, h.env.Paths.Ops, h.env.Paths.Scratch, filepath.Join(h.env.Paths.Opt, "releases")}
	out := map[string]string{}
	err := filepath.WalkDir(h.root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if slices.Contains(skip, p) {
			return filepath.SkipDir
		}
		if d.IsDir() || strings.HasPrefix(d.Name(), ".") || strings.HasPrefix(d.Name(), "ctrlz-adopt") {
			return nil
		}
		rel, err := filepath.Rel(h.root, p)
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			to, err := os.Readlink(p)
			out[filepath.ToSlash(rel)] = "-> " + to
			return err
		}
		b, err := os.ReadFile(p)
		out[filepath.ToSlash(rel)] = string(b)
		return err
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return out
}

// wentBack checks everything the way back leaves: the old panel whole behind its own firewall, the host files as they were, none of
// the release at work and no part of the run left that would close or change anything.
func (h *windowRig) wentBack(what string, before map[string]string) {
	h.t.Helper()
	t := h.t
	st := h.state()
	if st.Result != hostlock.AdoptReverted || st.FinishedAt == "" || st.Code == "" {
		t.Errorf("%s: state %+v", what, st)
	}
	if !h.oldContainers || !h.oldWrites || !h.oldTable || h.panelTable || h.newData || h.newApps {
		t.Errorf("%s: old %v/%v, old firewall %v, new firewall %v, new stack %v/%v", what, h.oldContainers, h.oldWrites, h.oldTable,
			h.panelTable, h.newData, h.newApps)
	}
	if a := h.aside(); len(a) > 0 {
		t.Errorf("%s: still renamed: %v", what, a)
	}
	if h.guard.table != "" || h.guard.bootRule() || h.guard.enabled[AdoptBackUnit] || h.guard.timer != "" {
		t.Errorf("%s: gate %v, boot rule %v, back enabled %v, deadline %q", what, h.guard.table != "", h.guard.bootRule(),
			h.guard.enabled[AdoptBackUnit], h.guard.timer)
	}
	for name, want := range map[string]modelUnit{
		adoptRenewTimer: {enabled: "enabled", active: "active"}, "ctrlz-firewall.service": {enabled: "enabled", active: "active"},
		"ctrlz-firewall.timer": {enabled: "enabled", active: "active"}, "ctrlz-firewall-boot.service": {enabled: "enabled", active: "active"},
		"nftables.service": {enabled: "masked", active: "inactive"}, adoptDockerUnit: {enabled: "enabled", active: "active"},
	} {
		if u := h.other[name]; u == nil || u.enabled != want.enabled || u.active != want.active {
			t.Errorf("%s: %s is %+v", what, name, u)
		}
	}
	now := h.hostFiles()
	for name, text := range before {
		if got, ok := now[name]; !ok || got != text {
			t.Errorf("%s: %s is %s, was %s", what, name, clipped(got), clipped(text))
		}
	}
	for name, text := range now {
		if _, ok := before[name]; !ok {
			t.Errorf("%s: %s is left: %s", what, name, clipped(text))
		}
	}
	if _, err := os.Lstat(filepath.Join(h.penv.Guard.Work, adoptFilesDir)); err == nil {
		t.Errorf("%s: the copy of the host files stayed", what)
	}
	// After a stop of the old panel a second try needs a rehearsal of its own; before it the one of the night still counts.
	_, err := os.Lstat(filepath.Join(h.penv.Guard.Work, adoptPreparedFile))
	if kept := err == nil; kept != (st.StoppedAt == "") {
		t.Errorf("%s: stopped_at %q and prepared.json kept %v", what, st.StoppedAt, kept)
	}
}

// clipped is a host file for a failure message: one of them is larger than a log should hold.
func clipped(s string) string {
	if len(s) > 200 {
		return fmt.Sprintf("%d bytes starting %q", len(s), s[:40])
	}
	return strconv.Quote(s)
}

// bigHostTool is what an operator has at the tool's place when he took it out of FILE to run `adopt` with it: a program far over
// the limit of the other host files (a real one is about 19 MiB). No two of its halves are alike, so a cut or doubled copy shows.
func (h *windowRig) bigHostTool() string {
	h.t.Helper()
	text := strings.Repeat("a", adoptFileCap) + strings.Repeat("b", 1<<20)
	writeAt(h.t, h.wenv.Host.HostTool.Tool, text)
	return text
}

// The host tool at its place passes `check`, `start` and the copy of step 2, and the run ends adopted with the release's tool there.
// A drop-in of chrony that the copy took is read by the takeover too, however long. Mutations: one limit for every kept file, which
// ends every night's run in step 2 with arm_failed; a narrower limit in the takeover than in the check.
func TestAdoptWindowTakesABigHostTool(t *testing.T) {
	h := newWindowRig(t)
	h.bigHostTool()
	dropIn := filepath.Join(h.penv.Guard.SystemdDir, "chrony.service.d", "nts.conf")
	b, err := os.ReadFile(dropIn)
	if err != nil {
		t.Fatal(err)
	}
	writeAt(t, dropIn, string(b)+strings.Repeat("# padding\n", 10000))
	h.start()
	if err, _ := h.job(0); err != nil {
		t.Fatalf("job (code %q): %v", h.state().Code, err)
	}
	h.adopted("a big host tool")
	if got, err := os.ReadFile(h.wenv.Host.HostTool.Tool); err != nil || string(got) != h.files["host/ctrlz"] {
		t.Errorf("the tool is not the release's: %v", err)
	}
	if _, err := os.Lstat(dropIn); err == nil {
		t.Error("the old drop-in of chrony stayed")
	}
}

// A run that fails late puts the same bytes of the tool back. Mutation: the way back reading its own copy under the limit of the
// other files, so that no try of it ever ends and the panel stays closed.
func TestAdoptWayBackPutsABigHostToolBack(t *testing.T) {
	h := newWindowRig(t)
	text := h.bigHostTool()
	before := h.hostFiles()
	h.failLate()
	if got, err := os.ReadFile(h.wenv.Host.HostTool.Tool); err != nil || string(got) == text {
		t.Fatalf("the takeover did not write the tool, so the way back has nothing to prove: %v", err)
	}
	h.back()
	h.wentBack("a big host tool", before)
}

// The way back reads manifest.json under a limit, so the window writes none above it. Mutation: writing whatever the walk found, which
// the way back then calls damaged while the panel is closed.
func TestAdoptManifestStaysWithinWhatTheWayBackReads(t *testing.T) {
	entry := adoptFileEntry{Path: "/" + strings.Repeat("p", 200), Kind: "absent"}
	m := adoptManifest{Entries: []adoptFileEntry{entry}}
	if _, err := adoptMarshalManifest(m); err != nil {
		t.Fatal(err)
	}
	m.Entries = slices.Repeat(m.Entries, adoptManifestCap/200+1)
	if _, err := adoptMarshalManifest(m); err == nil {
		t.Error("a list the way back cannot read was accepted")
	}
}

func (h *windowRig) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return h.RunStdin(ctx, nil, name, args...)
}

func (h *windowRig) RunStdin(ctx context.Context, in io.Reader, name string, args ...string) ([]byte, error) {
	if _, ok := ctx.Deadline(); !ok {
		h.t.Errorf("a call with no limit: %s", adoptCallName(name, args))
	}
	h.ticks++
	call := adoptCallName(name, args)
	h.window = append(h.window, call)
	out, err := h.hostAnswer(ctx, in, name, args...)
	h.tick(call)
	return out, err
}

// tick is what follows every effect on the host: the clock moves, the rules that must hold at every moment are asked, and the
// process dies when this is the call to die at.
func (h *windowRig) tick(call string) {
	h.guard.now += 100 * time.Millisecond
	h.workerRewrites()
	h.invariants(call)
	if h.ticks == h.killAt {
		panic(errKilled)
	}
}

// workerRewrites is the worker of the release, which writes its node file again as soon as it misses it, for as long as it runs
// (hostfw.Intact). So the way back can take the file away, or put the old one there, only after that worker is gone: every test of a
// way back that reaches a run with the new apps up holds it to that. Mutation: putting the node file back in step 3 alone, with the
// other host files, which leaves the release's file on the old panel.
func (h *windowRig) workerRewrites() {
	dir := filepath.Join(h.wenv.Host.Srv, "hostfw")
	if h.newApps && !hostfw.Intact(dir) {
		writeAt(h.t, filepath.Join(dir, hostfw.FileName), "written again by the worker\n")
	}
}

// invariants are the rules of 6 that hold whatever happens and wherever the process dies.
func (h *windowRig) invariants(after string) {
	f := h.wenv.store().Load()
	// A record that a case damaged says nothing about the run, so no rule that reads it can be asked.
	open := f.Exists && f.Problem == nil && f.State.Result == ""
	armed := h.guard.enabled[AdoptBackUnit] && h.guard.bootRule() && h.guard.timer == "waiting"
	gate := h.guard.table != ""
	oldDown := !h.oldContainers || !h.oldWrites
	bad := func(why string) { h.t.Errorf("after %q: %s", after, why) }
	if oldDown && open && f.State.StoppedAt == "" {
		bad("the old panel is stopped and no stopped_at says so")
	}
	if (oldDown || gate || h.panelTable) && open && !armed {
		bad("the run has closed or changed the host and no way back waits")
	}
	if (h.newData || h.newApps) && !gate && f.State.Result != hostlock.AdoptAdopted {
		bad("the release runs on the copy while the panel is open to everybody")
	}
	if h.newData && h.oldContainers {
		bad("the old stores and the new ones run together")
	}
	// The gate opens only on a panel that is whole, on one side or the other.
	if !gate && !h.guard.bootRule() && f.State.Result == hostlock.AdoptReverted && (oldDown || !h.oldTable || h.newData || h.newApps) {
		bad("the gate is open over a panel that is not back")
	}
}

func (h *windowRig) hostAnswer(ctx context.Context, in io.Reader, name string, args ...string) ([]byte, error) {
	line := strings.Join(args, " ")
	// "enable" fails the enabling that comes before the run is written, "arm" the one of Arm, after it.
	if name == "systemctl" && line == "enable "+AdoptBackUnit &&
		(h.broken == "enable" || (h.broken == "arm" && h.wenv.store().Load().Exists)) {
		return nil, errBroken
	}
	switch name {
	case "sh":
		if len(args) >= 4 && args[0] == "-c" && args[1] == string(adoptscript.Text()) {
			if out, err, ok := h.windowVerb(in, args[3], args[4:]); ok {
				return out, err
			}
		}
	case "systemctl":
		switch {
		case args[0] == "is-active" || args[0] == "list-units" || strings.Contains(line, "ctrlz-adopt-scratch"):
		case args[0] == "daemon-reload":
			if _, err := h.prepRig.systemctl(args); err != nil {
				return nil, err
			}
			return h.guard.systemctl(args)
		case strings.Contains(line, "ctrlz-adopt") || strings.Contains(line, "docker.service --property=DropInPaths"):
			return h.guard.systemctl(args)
		default:
			return h.systemctlOther(args)
		}
	case "nft":
		if out, err, ok := h.nft(in, args); ok {
			return out, err
		}
	}
	return h.prepRig.answer(ctx, in, name, args...)
}

func (h *windowRig) systemctlOther(args []string) ([]byte, error) {
	var units []string
	for _, a := range args[1:] {
		if !strings.HasPrefix(a, "-") {
			units = append(units, a)
		}
	}
	unit := func(n string) *modelUnit {
		u := h.other[n]
		if u == nil {
			if _, err := os.Stat(filepath.Join(h.penv.Guard.SystemdDir, n)); err != nil {
				return nil
			}
			u = &modelUnit{enabled: "disabled", active: "inactive", sub: "dead"}
			h.other[n] = u
		}
		return u
	}
	switch args[0] {
	case "show":
		u := unit(args[1])
		if u == nil {
			return []byte("ActiveState=inactive\nSubState=dead\n"), nil
		}
		return []byte("ActiveState=" + u.active + "\nSubState=" + u.sub + "\nResult=" + u.result + "\nExecMainStartTimestampMonotonic=" +
			strconv.FormatInt(u.started.Microseconds(), 10) + "\n"), nil
	case "is-enabled":
		u := unit(args[1])
		if u == nil {
			return []byte("not-found\n"), errors.New("not found")
		}
		if u.enabled == "enabled" {
			return []byte("enabled\n"), nil
		}
		return []byte(u.enabled + "\n"), errors.New(u.enabled)
	}
	for _, n := range units {
		u := unit(n)
		if u == nil && args[0] != "stop" {
			return nil, errors.New("no unit " + n)
		}
		if u == nil {
			continue
		}
		switch args[0] {
		case "stop":
			u.active, u.sub = "inactive", "dead"
		case "disable":
			u.enabled = "disabled"
			if slices.Contains(args, "--now") {
				u.active, u.sub = "inactive", "dead"
			}
		case "enable", "reenable":
			u.enabled = "enabled"
			if slices.Contains(args, "--now") {
				u.active, u.sub = "active", "waiting"
			}
		case "mask":
			u.enabled = "masked"
		case "unmask":
			if u.enabled == "masked" {
				u.enabled = "disabled"
			}
		case "reset-failed":
			if u.active == "failed" {
				u.active, u.sub = "inactive", "dead"
			}
		case "start", "restart":
			switch n {
			case adoptFirewallService:
				// A unit that is active is not started again, which is the trap of the takeover.
				if args[0] == "start" && u.active == "active" {
					continue
				}
				if err := h.firewallStarts(u); err != nil {
					return nil, err
				}
			case adoptDockerUnit:
				if h.broken == "dockerstart" {
					return nil, errBroken
				}
				if args[0] == "restart" {
					h.hung = false
				}
				u.active, u.sub = "active", "running"
			case "chrony.service":
				if h.broken == "chrony" {
					return nil, errBroken
				}
				u.active, u.sub = "active", "running"
			default:
				u.active, u.sub = "active", "waiting"
			}
		default:
			h.t.Errorf("a systemctl verb the model does not know: %v", args)
			return nil, errors.New("unknown verb")
		}
	}
	return nil, nil
}

// firewallStarts is what a start of ctrlz-firewall.service runs, which the unit file on the disk decides: the release's `firewall
// apply`, which writes firewall.nft and loads its one table, or the hand-made loader, which loads the file that is there and fails
// unless that leaves the old tables.
func (h *windowRig) firewallStarts(u *modelUnit) error {
	unit, err := os.ReadFile(filepath.Join(h.penv.Guard.SystemdDir, adoptFirewallService))
	if err != nil {
		return err
	}
	file := filepath.Join(h.env.Paths.Etc, "firewall.nft")
	switch {
	case strings.HasPrefix(string(unit), "old "):
		text, err := os.ReadFile(file)
		if err != nil || !strings.Contains(string(text), "table inet ctrlz {") || h.broken == "oldfirewall" {
			u.result, u.active, u.sub = "exit-code", "failed", "failed"
			return errBroken
		}
		h.oldTable, h.panelTable = true, false
		u.active, u.sub = "active", "exited"
	case h.broken == "firewall":
		u.result = "exit-code"
		return errBroken
	default:
		writeAt(h.t, file, "table inet ctrlz_panel {\n}\n")
		h.panelTable, h.oldTable = true, false
	}
	u.result, u.started = "success", h.guard.now
	return nil
}

// peers are the addresses the two nodes of the rig dial from.
func (h *windowRig) peers() []string { return []string{"198.51.100.101", "198.51.100.103"} }

func (h *windowRig) nft(in io.Reader, args []string) ([]byte, error, bool) {
	line := strings.Join(args, " ")
	set := func(table, name string, addrs []string) []byte {
		return []byte("table inet " + table + " {\n\tset " + name + " {\n\t\ttype ipv4_addr\n\t\telements = { " + strings.Join(addrs, ", ") +
			" }\n\t}\n}\n")
	}
	switch {
	case line == "-c -f -":
		return nil, nil, false
	case line == "list tables":
		out := "table ip filter\n"
		if h.guard.table != "" {
			out += "table inet ctrlz_gate\n"
		}
		if h.panelTable || h.oldTable {
			out += "table inet ctrlz_panel\n"
		}
		if h.oldTable {
			out += "table inet ctrlz\n"
		}
		return []byte(out), nil, true
	case line == "list chain inet ctrlz input":
		if !h.oldTable {
			return nil, errors.New("no such table"), true
		}
		return []byte("table inet ctrlz {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n" +
			"\t\tiifname { \"eth0\", \"ens7\" } tcp dport { 22, 80, 443 } accept\n\t}\n}\n"), nil, true
	case line == "list chain inet ctrlz_panel input":
		if !h.panelTable && !h.oldTable {
			return nil, errors.New("no such table"), true
		}
		return []byte("table inet ctrlz_panel {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\ttcp dport 22 accept\n\t}\n}\n"), nil, true
	case strings.HasPrefix(line, "list set inet ctrlz_panel src9443_"):
		if !h.panelTable {
			return nil, errors.New("no such table"), true
		}
		var in []string
		if strings.HasSuffix(line, "_4") {
			in = h.peers()
			if h.broken == "source" {
				in = in[:1]
			}
		}
		return set("ctrlz_panel", args[4], in), nil, true
	case strings.HasPrefix(line, "list set inet ctrlz_gate seen9443_"):
		var in []string
		if strings.HasSuffix(line, "_4") {
			in = h.peers()
			if h.broken == "silent" {
				in = in[:1]
			}
		}
		return set("ctrlz_gate", args[4], in), nil, true
	case strings.HasPrefix(line, "flush set inet ctrlz_gate seen9443_"):
		return nil, nil, true
	case args[0] == "list" && args[1] == "set":
		h.t.Errorf("a set the model does not know: %s", line)
		return nil, errors.New("unknown set"), true
	}
	out, err := h.guard.nft(nil, args)
	if args[0] == "-f" && args[1] == "-" {
		b, rerr := io.ReadAll(in)
		if rerr != nil {
			h.t.Fatal(rerr)
		}
		out, err = h.guard.nft(b, args)
	}
	return out, err, true
}

// windowVerb answers the verbs of host-adopt.sh that the run alone has.
func (h *windowRig) windowVerb(in io.Reader, verb string, args []string) ([]byte, error, bool) {
	no := func(why string) ([]byte, error, bool) {
		h.t.Errorf("verb %s out of order: %s", verb, why)
		return nil, errors.New(why), true
	}
	ok := func(out string) ([]byte, error, bool) { return []byte(out), nil, true }
	// The verbs that ask Docker answer only while it runs, and not at all while it hangs.
	switch verb {
	case "pre-list", "new-down", "put-back", "old-data", "old-views", "old-up", "old-health", "old-ready", "pre-remove", "tags-remove":
		switch {
		case h.other[adoptDockerUnit].active != "active":
			return nil, &ExitError{"sh", 1}, true
		case h.hung:
			return nil, &ExitError{"sh", 124}, true
		}
	}
	switch verb {
	case "pre-list":
		if len(args) > 1 || len(args) == 1 && args[0] != "whole" {
			return no(strings.Join(args, " "))
		}
		left := h.aside()
		if h.shortLists > 0 && len(left) > 0 {
			h.shortLists--
			left = left[1:]
		}
		return ok(strings.Join(left, "\n") + "\n")
	case "new-down":
		if h.oldContainers {
			return no("the project is taken down while the old stack runs")
		}
		h.newData, h.newApps = false, false
		return ok("")
	case "put-back":
		if h.newData || h.newApps || h.oldContainers || len(args) != 1 {
			return no("a volume moved under a container")
		}
		dir := h.volumeDir(args[0])
		if _, err := os.Lstat(dir + adoptPreSuffix); err == nil {
			if err := os.RemoveAll(dir); err != nil {
				return no(err.Error())
			}
			if err := os.Rename(dir+adoptPreSuffix, dir); err != nil {
				return no(err.Error())
			}
		}
		return ok("")
	case "old-data":
		switch {
		case !slices.Equal(args, []string{filepath.Join(h.env.Paths.Opt, "deploy", "compose")}):
			return no(strings.Join(args, " "))
		case h.newData || h.newApps || len(h.aside()) > 0:
			return no("the old stores start beside the new stack or without their data")
		case h.broken == "olddata":
			return nil, errBroken, true
		}
		h.stores = true
		return ok("")
	case "old-views":
		if h.broken == "olddata" {
			return nil, errBroken, true
		}
		if !h.stores {
			return no("the views are looked at with no store running")
		}
		sql, err := io.ReadAll(in)
		if err != nil || !strings.Contains(string(sql), "DROP VIEW IF EXISTS ctrlz.mv_reason;") ||
			!strings.Contains(string(sql), "CREATE MATERIALIZED VIEW IF NOT EXISTS ctrlz.mv_domain TO ctrlz.agg_domain") {
			return no("not the Up section of the view migration")
		}
		if h.broken == "oldviews" {
			return nil, errBroken, true
		}
		if h.views >= 5 {
			return ok("")
		}
		h.views = 5
		return ok("made\n")
	case "old-up":
		current, _ := present(filepath.Join(h.env.Paths.Opt, "current"))
		compose, _ := present(filepath.Join(h.env.Paths.Etc, "compose.env"))
		switch {
		case !slices.Equal(args, []string{filepath.Join(h.env.Paths.Opt, "deploy", "compose")}):
			return no(strings.Join(args, " "))
		case h.newData || h.newApps || len(h.aside()) > 0:
			return no("the old stack starts beside the new one or without its data")
		case !h.oldTable:
			return no("the old stack starts without its firewall")
		case current || compose:
			return no("the release is still in place")
		case h.broken == "oldup":
			return nil, errBroken, true
		}
		h.oldContainers, h.oldWrites, h.stores = true, true, true
		return ok("")
	case "old-health":
		if !h.oldContainers {
			return ok("")
		}
		out := "migrate exited 0\n"
		for _, s := range adoptServices() {
			health := "healthy"
			if h.broken == "oldhealth" && s == "worker" {
				health = "unhealthy"
			}
			out += s + " running " + health + " 0\n"
		}
		return ok(out)
	case "old-ready":
		if !h.oldContainers {
			return nil, errors.New("not running"), true
		}
		return ok("")
	case "pre-remove":
		if len(args) != 1 || !slices.Contains(adoptPlaces(), args[0]) {
			return no(strings.Join(args, " "))
		}
		if err := os.RemoveAll(h.volumeDir(args[0]) + adoptPreSuffix); err != nil {
			return no(err.Error())
		}
		return ok("")
	case "tags-remove":
		h.removed = append(h.removed, args...)
		return ok("")
	case "stop-writers":
		if !h.oldContainers {
			return no("no old stack")
		}
		h.oldWrites = false
		return ok("")
	case "counts":
		if h.oldWrites {
			return no("counted while something writes")
		}
		if h.newData && h.broken == "counts" {
			return ok("2|2|2|2|2|1|2|2\n")
		}
		return ok("2|2|2|2|2|2|2|2\n")
	case "audit-head":
		return ok("7|" + strings.Repeat("ab", 32) + "\n")
	case "down":
		if h.oldWrites {
			return no("down before the writers stopped")
		}
		h.oldContainers, h.stores = false, false
		return ok("")
	case "pg-shutdown":
		if h.oldContainers || !slices.Equal(args, []string{"ctrlz/postgres:pre-adopt"}) {
			return no(strings.Join(args, " "))
		}
		return ok("")
	case "set-aside":
		if h.oldContainers || h.newData {
			return no("a volume moved under a container")
		}
		dir := filepath.Join(h.root, "volumes", "ctrlz_"+args[0], "_data")
		if args[0] == "pgdata" {
			dir = filepath.Join(dir, "18", "docker")
		}
		if err := os.Rename(dir, dir+".pre-adopt"); err != nil {
			return no(err.Error())
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			h.t.Fatal(err)
		}
		return ok("")
	case "db-schema":
		if !h.newData {
			return no("no database")
		}
		if h.broken == "version" {
			return ok("139|139\n")
		}
		return ok("139|140\n")
	case "db-lease":
		return ok("1\n")
	case "schema-dump":
		if h.broken == "schema" {
			return ok(h.liveSchema + "CREATE POLICY open ON ctrlz.users USING (true);\n")
		}
		return ok(h.liveSchema)
	case "schema-roles":
		return ok(adoptDumpRoles)
	case "keys-status":
		part := "key 1: 2 (all open)"
		if h.broken == "keys" {
			part = "key 1: 2 (1 open, 1 not readable)"
		}
		return ok("domain admin_totp: 1\n  admin_users.totp_secret_ct: " + part + "\n")
	case "audit-verify":
		b, err := io.ReadAll(in)
		if err != nil || string(b) != `{"kind":"head","audit_id":7,"audit_hash":"`+strings.Repeat("ab", 32)+`"}`+"\n" {
			return no("the head on standard input: " + string(b))
		}
		if h.broken == "audit" {
			return nil, errBroken, true
		}
		return ok("")
	case "unhealthy-logs":
		return ok("")
	case "hub-pin":
		if h.broken == "pin" && h.newApps {
			other := sha256.Sum256([]byte("another key"))
			return ok(base64.StdEncoding.EncodeToString(other[:]) + "\n")
		}
	}
	return nil, nil, false
}

// Do is host-upgrade.sh.
func (h *windowRig) Do(ctx context.Context, verb, releaseDir string, args ...string) error {
	if _, ok := ctx.Deadline(); !ok {
		h.t.Errorf("upgrade %s with no limit", verb)
	}
	h.ticks++
	h.window = append(h.window, "upgrade "+verb)
	if verb == "image-rm" {
		h.removed = append(h.removed, args...)
		h.tick("upgrade " + verb)
		return nil
	}
	err := h.upgradeVerb(verb, releaseDir)
	h.tick("upgrade " + verb)
	return err
}

func (h *windowRig) upgradeVerb(verb, releaseDir string) error {
	if releaseDir != filepath.Join(h.env.Paths.Opt, "releases", "26.12.1") {
		h.t.Errorf("upgrade %s ran on %s", verb, releaseDir)
	}
	if h.broken == verb {
		return errBroken
	}
	switch verb {
	case "data":
		if h.oldContainers || !h.panelTable {
			h.t.Error("the stores started before the old stack was gone or the firewall was the release's")
		}
		h.newData = true
	case "bootstrap-repair", "migrate":
		if !h.newData {
			h.t.Errorf("%s with no database", verb)
		}
		// Cut between the DROP of a view and its CREATE, by the deadline or a kill.
		if verb == "migrate" && h.broken == "viewcut" {
			h.views = 4
			return errBroken
		}
	case "apps":
		b, err := os.ReadFile(filepath.Join(h.env.Paths.Etc, "compose.env"))
		if err != nil || !strings.Contains(string(b), "\nCTRLZ_WORKER_DNS1=203.0.113.53\n") ||
			!strings.Contains(string(b), "CTRLZ_SECRETS_DIR="+h.env.Paths.Secrets) {
			h.t.Errorf("the applications started with a compose.env that is not the release's: %v\n%s", err, b)
		}
		h.newApps = true
		if h.broken != "nodefile" {
			h.firewallRan()
		}
	case "ready":
		if !h.newApps {
			return errors.New("not started")
		}
	default:
		h.t.Errorf("an upgrade verb the model does not know: %s", verb)
	}
	return nil
}

// firewallRan is the run of the path unit on the new worker's node file.
func (h *windowRig) firewallRan() {
	st := hostfw.State{CheckedAt: h.now, Failures: []string{}, Sets: &hostfw.File{Sources9443: h.peers(), WrittenAt: h.now.Truncate(time.Second)}}
	writeAt(h.t, filepath.Join(h.wenv.Host.Firewall.StateDir, "firewall.json"), mustJSON(h.t, st))
}

type windowCompose struct{ h *windowRig }

func (c windowCompose) Do(ctx context.Context, verb string, args ...string) ([]byte, error) {
	h := c.h
	if _, ok := ctx.Deadline(); !ok {
		h.t.Errorf("compose %s with no limit", verb)
	}
	h.ticks++
	h.window = append(h.window, "compose "+verb)
	var out []byte
	var err error
	switch verb {
	case "gen-secrets":
		writeAt(h.t, filepath.Join(h.env.Paths.Secrets, "clickhouse_backup_password"), strings.Repeat("n", 49))
		if h.broken == "gensecrets" {
			// The copy is read-only, as it should be; gen-secrets.sh runs as root and could write over it all the same.
			root := filepath.Join(h.env.Paths.Secrets, "kek_root")
			if err := os.Chmod(root, 0o600); err != nil {
				h.t.Fatal(err)
			}
			writeAt(h.t, root, "another")
		}
	case "health":
		out = []byte("api running healthy 0\nworker running healthy 0\nmigrate exited 0\n")
		if h.broken == "health" {
			out = []byte("api running unhealthy 0\n")
		}
	default:
		h.t.Errorf("a compose verb the run has no business with: %s %v", verb, args)
		err = errors.New("unknown verb")
	}
	h.tick("compose " + verb)
	return out, err
}

// start is `adopt start` on the rig; it fails the test on a refusal.
func (h *windowRig) start() {
	h.t.Helper()
	r, err := AdoptStart(context.Background(), h.wenv, h.archive)
	if err != nil || len(r.Refused) != 0 || r.Run == "" {
		h.t.Fatalf("start: %+v, %v", r, err)
	}
}

// job runs `adopt job` until it ends or until call number killAt.
func (h *windowRig) job(killAt int) (err error, killed bool) {
	h.ticks, h.killAt, h.window = 0, killAt, nil
	h.guard.job = "activating"
	defer func() {
		h.killAt = 0
		if r := recover(); r != nil {
			if r != errKilled {
				panic(r)
			}
			killed = true
		}
	}()
	err = AdoptJob(context.Background(), h.wenv)
	h.guard.job = ""
	if err != nil {
		h.guard.job = "failed"
	}
	return err, false
}

// wayBack is what the back unit does after the job ended without finishing, until it ends or until call number killAt.
func (h *windowRig) wayBack(killAt int) (err error, killed bool) {
	h.ticks, h.killAt, h.window = 0, killAt, nil
	defer func() {
		h.killAt = 0
		if r := recover(); r != nil {
			if r != errKilled {
				panic(r)
			}
			killed = true
		}
	}()
	if err := h.wenv.guard().StopJob(context.Background()); err != nil {
		return err, false
	}
	return AdoptBackRun(context.Background(), h.wenv), false
}

// back is a way back that must work.
func (h *windowRig) back() {
	h.t.Helper()
	if err, _ := h.wayBack(0); err != nil {
		h.t.Fatalf("the way back: %v\n%s", err, strings.Join(h.window, "\n"))
	}
}

func (h *windowRig) state() AdoptState {
	h.t.Helper()
	f := h.wenv.store().Load()
	if f.Problem != nil {
		h.t.Fatal(f.Problem)
	}
	return f.State
}

// adopted checks everything a run that succeeded leaves.
func (h *windowRig) adopted(what string) {
	h.t.Helper()
	t := h.t
	st := h.state()
	if st.Result != hostlock.AdoptAdopted || st.FinishedAt == "" || st.StoppedAt == "" || st.NotePending || st.Code != "" {
		t.Errorf("%s: state %+v", what, st)
	}
	if want := installNow.Add(adoptKeepOld); st.RemoveAfter == "" || st.RemoveAfter < want.Format(time.RFC3339) {
		t.Errorf("%s: remove_after %q", what, st.RemoveAfter)
	}
	if h.guard.table != "" || h.guard.bootRule() || h.guard.enabled[AdoptBackUnit] || h.guard.timer != "" {
		t.Errorf("%s: gate %v, boot rule %v, back enabled %v, deadline %q", what, h.guard.table != "", h.guard.bootRule(),
			h.guard.enabled[AdoptBackUnit], h.guard.timer)
	}
	if !h.guard.enabled[AdoptCleanupTimer] {
		t.Errorf("%s: the cleanup timer is not armed", what)
	}
	for _, u := range []string{adoptRenewTimer, "ctrlz-backup-wal.timer"} {
		if m := h.other[u]; m == nil || m.enabled != "enabled" || m.active != "active" {
			t.Errorf("%s: %s is %+v", what, u, m)
		}
	}
	if len(h.events) == 0 || h.events[len(h.events)-1] != "release.upgraded none 26.12.1" {
		t.Errorf("%s: events %v", what, h.events)
	}
	// The release runs and the old side is kept: nothing of the way back was done to it.
	if !h.newData || !h.newApps || h.oldContainers || len(h.aside()) != len(adoptPlaces()) {
		t.Errorf("%s: new stack %v/%v, old containers %v, renamed %v", what, h.newData, h.newApps, h.oldContainers, h.aside())
	}
}

// A run that succeeds: its order, and what it leaves on the host. Mutations: taking the gate down before the commit; starting the
// new firewall without stopping the hand-made unit that is active for ever; not writing the DNS lines before the applications;
// copying the secrets with another mode; leaving the hand-made allow files or the old drop-in of chrony; writing no copy of the host
// files; arming no cleanup timer.
func TestAdoptWindowConvertsThePanel(t *testing.T) {
	h := newWindowRig(t)
	h.start()
	if h.guard.job != "activating" {
		t.Fatalf("start did not start the job: %q", h.guard.job)
	}
	// Before the job has written anything `status` already says it is at work. Mutation: 0, which reads as done.
	if s, err := ReadAdoptStatus(context.Background(), h.wenv); err != nil || s.Exit() != AdoptStatusOpen || s.settled() {
		t.Errorf("status right after start: exit %d, %v", s.Exit(), err)
	}
	err, _ := h.job(0)
	if err != nil {
		t.Fatalf("job: %v\n%s", err, strings.Join(h.window, "\n"))
	}
	h.adopted("run")

	at := func(prefix string) int {
		i := slices.IndexFunc(h.window, func(c string) bool { return strings.HasPrefix(c, prefix) })
		if i < 0 {
			t.Fatalf("no call %q in\n%s", prefix, strings.Join(h.window, "\n"))
		}
		return i
	}
	order := []string{
		"systemctl start " + AdoptDeadlineUnit, "systemctl disable --now " + adoptRenewTimer, "nft -f " + h.penv.Guard.gateFile(),
		"script stop-writers", "script counts", "script audit-head", "script down", "script pg-shutdown", "script set-aside pgdata",
		"compose gen-secrets", "systemctl stop " + adoptFirewallService, "systemctl mask nftables.service", "systemctl start " + adoptFirewallService,
		"upgrade data", "upgrade bootstrap-repair", "upgrade migrate", "script db-schema", "script schema-dump", "upgrade apps",
		"script audit-verify", "nft flush set inet ctrlz_gate seen9443_4", "nft -f -",
	}
	for i := 1; i < len(order); i++ {
		if at(order[i-1]) >= at(order[i]) {
			t.Errorf("%q does not come before %q", order[i-1], order[i])
		}
	}

	read := func(p ...string) string {
		b, err := os.ReadFile(filepath.Join(append([]string{h.root}, p...)...))
		if err != nil {
			t.Error(err)
		}
		return string(b)
	}
	if got, want := read("srv", "secrets", "kek_root"), read("opt", "secrets", "kek_root"); got != want {
		t.Error("kek_root is not the old file")
	}
	if adoptSecretMode("kek_root") != 0o400 || adoptSecretMode("kek_auth_mac") != 0o444 {
		t.Error("the modes of the copied secrets")
	}
	if conf := read("etc", "firewall.conf"); !strings.Contains(conf, "eth0") {
		t.Errorf("firewall.conf:\n%s", conf)
	}
	if _, _, err := hostfw.Parse([]byte(read("srv", "hostfw", hostfw.FileName)), true); err != nil {
		t.Errorf("the first node file: %v", err)
	}
	for _, gone := range [][]string{{"chrony", "nodes.d", "test-node-9.conf"}, {"systemd", "chrony.service.d", "nts.conf"}} {
		if _, err := os.Lstat(filepath.Join(append([]string{h.root}, gone...)...)); err == nil {
			t.Errorf("%v stayed", gone)
		}
	}
	env := read("etc", "compose.env")
	for _, want := range []string{"CTRLZ_PANEL_HOST=panel.localhost", "CTRLZ_ENV_FILE=" + filepath.Join(h.env.Paths.Etc, "compose.env")} {
		if !strings.Contains(env, want) {
			t.Errorf("compose.env has no %s:\n%s", want, env)
		}
	}
	// The copy of the host files holds what stood before: the hand-made units, the old allow file and the certificate timer.
	manifest := read("work", adoptFilesDir, adoptManifestName)
	for _, want := range []string{"ctrlz-firewall-check.service", "test-node-9.conf", `"name": "ctrlz-acme-renew.timer",` + "\n   " + `"enabled": "enabled"`} {
		if !strings.Contains(manifest, want) {
			t.Errorf("the manifest has no %s:\n%s", want, manifest)
		}
	}
	if st := h.state(); !slices.Equal(st.Peers, h.peers()) || st.Counts["sessions"] != 2 || st.Counts["api_tokens"] != 2 ||
		len(st.HubPin) != 2*sha256.Size || st.BelowFloor != true || st.OldCommit != adoptOldCommit {
		t.Errorf("state %+v", st)
	}
	if _, err := hex.DecodeString(h.state().HubPin); err != nil {
		t.Errorf("hub_pin: %v", err)
	}
	// A second start says that it is done and changes nothing.
	h.window = nil
	r, err := AdoptStart(context.Background(), h.wenv, h.archive)
	if err != nil || !r.Adopted || r.Release != "26.12.1" || len(h.window) != 0 {
		t.Errorf("a second start: %+v, %v, calls %v", r, err, h.window)
	}
	s, err := ReadAdoptStatus(context.Background(), h.wenv)
	if err != nil || s.Exit() != 0 || !s.settled() {
		t.Errorf("status: exit %d, %v, %+v", s.Exit(), err, s)
	}
}

// killStart is `adopt start` until call number killAt.
func (h *windowRig) killStart(killAt int) (killed bool) {
	h.ticks, h.killAt, h.window = 0, killAt, nil
	defer func() {
		h.killAt = 0
		if r := recover(); r != nil {
			if r != errKilled {
				panic(r)
			}
			killed = true
		}
	}()
	h.start()
	return false
}

// endsAfterPowerCut holds the same kill to a power cut. A killed process leaves systemd to start the way back (OnFailure=); after a
// boot only what is enabled starts, and of a run that is the back unit alone. The boot rule closes the gate and starts nothing.
func (h *windowRig) endsAfterPowerCut(where string) {
	h.t.Helper()
	v, err := h.wenv.guard().Verdict()
	if err != nil {
		h.t.Fatal(err)
	}
	if v.Action != AdoptNothing && !h.guard.enabled[AdoptBackUnit] {
		h.t.Errorf("%s: after a power cut nothing would end the run (%s)", where, v.Say)
	}
}

// failLate is a run that fails at the last check: the host is taken over whole, so the way back has every step to do.
func (h *windowRig) failLate() {
	h.t.Helper()
	h.start()
	h.broken = "audit"
	if err, _ := h.job(0); err == nil {
		h.t.Fatal("the run succeeded")
	}
	h.broken = ""
}

// `start`, the job and the way back, each killed at each of its outside calls and run again. The host ends whole on the old stack or
// committed on the new one, never between; the rules of invariants hold at every call on the way there. Mutations: the boot rule
// after the gate; stopped_at after the first stop; OpenGate before the result is written; a finish that cannot run again over its own
// half; a back unit that reverts a committed run; a way back that, run again over its own half, finds its copy used up, its volumes
// gone or the new stack still standing, or that opens the gate before the old panel is up; the way back enabled for boot only after
// the run is open, or disabled before the run is finished.
func TestAdoptKilledAtEachCall(t *testing.T) {
	probe := newWindowRig(t)
	if probe.killStart(0) {
		t.Fatal("killed with no call to die at")
	}
	startCalls := probe.ticks
	if err, _ := probe.job(0); err != nil {
		t.Fatal(err)
	}
	jobCalls := probe.ticks
	back := newWindowRig(t)
	back.failLate()
	back.back()
	backCalls := back.ticks
	if startCalls < 5 || jobCalls < 100 || backCalls < 60 {
		t.Fatalf("only %d, %d and %d outside calls", startCalls, jobCalls, backCalls)
	}
	var committed, reverted atomic.Int32
	// The inner groups return when every one of their parallel cases has, so the counts below are complete.
	t.Run("start", func(t *testing.T) {
		for kill := 1; kill <= startCalls; kill++ {
			t.Run(strconv.Itoa(kill), func(t *testing.T) {
				t.Parallel()
				h := newWindowRig(t)
				before := h.hostFiles()
				if !h.killStart(kill) {
					t.Fatal("start ended first")
				}
				where := "kill at " + h.window[len(h.window)-1]
				// What systemd was asked for runs whatever became of the session; without it a second `start` begins again.
				if h.guard.job != "activating" {
					if !maps.Equal(before, h.hostFiles()) || h.wenv.store().Load().Exists || !h.oldWrites {
						t.Errorf("%s: a start with no job changed the host", where)
					}
					h.start()
				}
				if err, _ := h.job(0); err != nil {
					t.Fatalf("%s: the job after it: %v", where, err)
				}
				h.adopted(where)
			})
		}
	})
	t.Run("job", func(t *testing.T) {
		for kill := 1; kill <= jobCalls; kill++ {
			t.Run(strconv.Itoa(kill), func(t *testing.T) {
				t.Parallel()
				h := newWindowRig(t)
				before := h.hostFiles()
				h.start()
				if _, killed := h.job(kill); !killed {
					t.Fatal("the run ended first")
				}
				where := "kill at " + h.window[len(h.window)-1]
				f := h.wenv.store().Load()
				h.endsAfterPowerCut(where)
				h.back()
				switch {
				case !f.Exists:
					if h.guard.table != "" || !h.oldContainers || !h.oldWrites || !h.oldTable || !maps.Equal(before, h.hostFiles()) {
						t.Errorf("%s: the panel was touched before the run was written", where)
					}
				case f.State.Result == "":
					reverted.Add(1)
					h.wentBack(where, before)
				default:
					committed.Add(1)
					h.adopted(where)
				}
			})
		}
	})
	t.Run("back", func(t *testing.T) {
		for kill := 1; kill <= backCalls; kill++ {
			t.Run(strconv.Itoa(kill), func(t *testing.T) {
				t.Parallel()
				h := newWindowRig(t)
				before := h.hostFiles()
				h.failLate()
				if _, killed := h.wayBack(kill); !killed {
					t.Fatal("the way back ended first")
				}
				where := "kill at " + h.window[len(h.window)-1]
				h.endsAfterPowerCut(where)
				h.back()
				h.wentBack(where, before)
			})
		}
	})
	if (committed.Load() == 0 || reverted.Load() == 0) && !t.Failed() {
		t.Errorf("%d kills fell behind the commit and %d before it", committed.Load(), reverted.Load())
	}
}

// Each check and each step that fails ends the job with its closed word, with no result, the gate still closed and the way back
// armed: the back unit is what follows. Mutations: dropping the check of the case, or committing over its error.
func TestAdoptWindowStopsOnARedCheck(t *testing.T) {
	cases := []struct{ broken, code string }{
		{"gensecrets", "copy_failed"}, {"firewall", "firewall_not_ran"}, {"data", "data_failed"}, {"migrate", "migrate_failed"},
		{"version", "schema_version"}, {"counts", "counts_differ"}, {"schema", "schema_differ"}, {"apps", "apps_failed"},
		{"health", "services_unhealthy"}, {"pin", "hub_pin_differs"}, {"hubchain", "hub_cert_chain"}, {"keys", "kek_unreadable"},
		{"webcert", "web_cert_differs"}, {"audit", "audit_broken"}, {"nodefile", "firewall_bad"}, {"source", "node_source_lost"},
		{"silent", "node_source_lost"},
	}
	for _, c := range cases {
		t.Run(c.broken, func(t *testing.T) {
			h := newWindowRig(t)
			before := h.hostFiles()
			h.start()
			h.broken = c.broken
			err, _ := h.job(0)
			if err == nil {
				t.Fatal("the run succeeded")
			}
			st := h.state()
			if st.Code != c.code || st.Result != "" || st.FinishedAt != "" {
				t.Errorf("code %q, result %q: %v", st.Code, st.Result, err)
			}
			if h.guard.table == "" || !h.guard.bootRule() || !h.guard.enabled[AdoptBackUnit] {
				t.Error("the panel is not held closed for the way back")
			}
			s, err := ReadAdoptStatus(context.Background(), h.wenv)
			if err != nil || s.Exit() != AdoptStatusOpen {
				t.Errorf("status: exit %d, %v", s.Exit(), err)
			}
			h.broken = ""
			h.back()
			h.wentBack(c.broken, before)
			if got := h.state().Code; got != c.code {
				t.Errorf("the way back wrote the code %q over %q", got, c.code)
			}
			if s, err = ReadAdoptStatus(context.Background(), h.wenv); err != nil || s.Exit() != AdoptStatusReverted {
				t.Errorf("status after the way back: exit %d, %v", s.Exit(), err)
			}
		})
	}
}

// `start` refuses while the owner is still awake, and then nothing is left for a job: no request, no job started, nothing changed.
// Mutations: starting the job over a refusal, or leaving its request behind, so that a job started by hand later would act on it.
func TestAdoptStartRefusesAndStartsNothing(t *testing.T) {
	cases := []struct {
		word   string
		break_ func(h *windowRig)
	}{
		{AdoptWebCert, func(h *windowRig) { h.broken = "nocert" }},
		{AdoptNotPrepared, func(h *windowRig) { h.now = h.now.Add(7 * time.Hour) }},
		{AdoptChecksSlow, func(h *windowRig) { h.slowChecks(adoptStartChecksMax + time.Second) }},
	}
	for _, c := range cases {
		t.Run(c.word, func(t *testing.T) {
			h := newWindowRig(t)
			c.break_(h)
			r, err := AdoptStart(context.Background(), h.wenv, h.archive)
			if err != nil || r.Run != "" || !slices.ContainsFunc(r.Refused, func(x AdoptRefusal) bool { return x.Word == c.word }) {
				t.Fatalf("start: %+v, %v", r, err)
			}
			if h.guard.job != "" || h.wenv.store().Load().Exists {
				t.Errorf("a refused start started the job: %q", h.guard.job)
			}
			if _, err := os.Lstat(filepath.Join(h.penv.Guard.Work, adoptRequestName)); err == nil {
				t.Error("a refused start left a request")
			}
		})
	}
}

// slowChecks makes step 1 of the next `start` take d: the time passes once, at the first certificate that is asked for.
func (h *windowRig) slowChecks(d time.Duration) {
	cert, spent := h.wenv.WebCert, false
	h.wenv.WebCert = func(ctx context.Context, host string) ([]byte, error) {
		if !spent {
			h.guard.now, spent = h.guard.now+d, true
		}
		return cert(ctx, host)
	}
}

// Checks that end within the limit of `start` start the job, and the answer says how long they took. Mutations: a limit far below
// the one written, or a note without the measured time, which is all a lab run has to show how near a host is.
func TestAdoptStartSaysHowLongTheChecksTook(t *testing.T) {
	h := newWindowRig(t)
	h.slowChecks(50 * time.Second) // the rig's own calls add a few seconds
	r, err := AdoptStart(context.Background(), h.wenv, h.archive)
	if err != nil || len(r.Refused) != 0 || r.Run == "" {
		t.Fatalf("start: %+v, %v", r, err)
	}
	if !slices.ContainsFunc(r.Notes, func(n string) bool { return strings.HasPrefix(n, "the checks took 5") }) {
		t.Errorf("notes: %q", r.Notes)
	}
}

// A way back that cannot be armed ends the job in step 2 with its word: the gate is not loaded and the old panel is not touched, and
// the back unit ends the run. Mutation: going on to the gate over a failed arming.
func TestAdoptArmFails(t *testing.T) {
	h := newWindowRig(t)
	before := h.hostFiles()
	h.start()
	h.broken = "arm"
	if err, _ := h.job(0); err == nil {
		t.Fatal("the run succeeded")
	}
	st := h.state()
	if st.Code != AdoptArmFailed || st.Result != "" || st.StoppedAt != "" {
		t.Errorf("state %+v", st)
	}
	if h.guard.table != "" || !h.oldWrites || h.other[adoptRenewTimer].enabled != "enabled" {
		t.Error("a run that could not be armed changed the host")
	}
	h.broken = ""
	h.back()
	h.wentBack("arm", before)
	// Nothing was stopped, so the way back asks Docker nothing. Mutation: going through every step for a panel that was not touched.
	for _, c := range h.window {
		if strings.HasPrefix(c, "script old-") || c == "script new-down" || strings.HasPrefix(c, "script pre-list") {
			t.Errorf("the way back of an untouched panel ran %q", c)
		}
	}
}

// A way back that cannot be enabled opens no run: the job ends in step 2 with `arm_failed` in the answer of the start, which is what
// `status --wait` reads, and nothing of the panel changed. Mutation: writing the run before the way back is enabled for boot.
func TestAdoptOpensNoRunWithoutTheWayBack(t *testing.T) {
	h := newWindowRig(t)
	before := h.hostFiles()
	h.start()
	h.broken = "enable"
	if err, _ := h.job(0); err == nil {
		t.Fatal("the run succeeded")
	}
	if h.wenv.store().Load().Exists {
		t.Error("a run is open that no boot would end")
	}
	s, err := ReadAdoptStatus(context.Background(), h.wenv)
	if err != nil || len(s.Refused) != 1 || s.Refused[0].Word != AdoptArmFailed {
		t.Errorf("status: %+v, %v", s.Refused, err)
	}
	if h.guard.table != "" || !h.oldWrites || h.other[adoptRenewTimer].enabled != "enabled" || !maps.Equal(before, h.hostFiles()) {
		t.Error("a run that was never opened changed the host")
	}
}

// An event that cannot be written does not undo or hold the conversion: the finish ends and note_pending stays for the cleanup.
// Mutation: failing the finish, or clearing note_pending without the event.
func TestAdoptFinishKeepsAnOwedEvent(t *testing.T) {
	h := newWindowRig(t)
	h.start()
	h.broken = "note"
	if err, _ := h.job(0); err != nil {
		t.Fatal(err)
	}
	if st := h.state(); st.Result != hostlock.AdoptAdopted || st.FinishedAt == "" || !st.NotePending {
		t.Errorf("state %+v", st)
	}
}

// A refusal of step 1 changes nothing and ends the job with 0, so no way back starts; `status` reads why. Each case breaks what
// `start` saw between the start and the job. Mutations: the job trusting what `start` checked.
func TestAdoptJobRefusesAndChangesNothing(t *testing.T) {
	cases := []struct {
		word   string
		break_ func(h *windowRig)
	}{
		{AdoptNotPrepared, func(h *windowRig) { h.now = h.now.Add(7 * time.Hour); h.restamp() }},
		{AdoptInputsDiffer, func(h *windowRig) {
			writeAt(h.t, filepath.Join(h.penv.Guard.Work, adoptNewDir, "firewall.conf"), "other\n")
		}},
		{AdoptRenewing, func(h *windowRig) {
			h.other["ctrlz-acme-renew.service"] = &modelUnit{enabled: "disabled", active: "activating", sub: "start"}
		}},
		{AdoptStackDown, func(h *windowRig) { h.out["stack"] = "" }},
	}
	for _, c := range cases {
		t.Run(c.word, func(t *testing.T) {
			h := newWindowRig(t)
			h.start()
			c.break_(h)
			err, _ := h.job(0)
			if err != nil {
				t.Fatalf("job: %v", err)
			}
			if f := h.wenv.store().Load(); f.Exists {
				t.Errorf("adopt.json was written: %+v", f.State)
			}
			if h.guard.table != "" || h.guard.bootRule() || !h.oldWrites || h.other[adoptRenewTimer].enabled != "enabled" {
				t.Error("a refused run changed the host")
			}
			h.broken = ""
			s, err := ReadAdoptStatus(context.Background(), h.wenv)
			if err != nil || s.Exit() != AdoptRefused || !slices.ContainsFunc(s.Refused, func(r AdoptRefusal) bool { return r.Word == c.word }) {
				t.Errorf("status: exit %d, %v, %+v", s.Exit(), err, s.Refused)
			}
		})
	}
}

// restamp keeps the request of `start` fresh when a case moves the clock.
func (h *windowRig) restamp() {
	file := filepath.Join(h.penv.Guard.Work, adoptRequestName)
	b, err := os.ReadFile(file)
	if err != nil {
		h.t.Fatal(err)
	}
	text := string(b)
	i := strings.Index(text, `"at":"`) + len(`"at":"`)
	writeAt(h.t, file, text[:i]+h.now.UTC().Format(time.RFC3339)+text[i+strings.Index(text[i:], `"`):])
}

// The job runs only on a request of `start`, once. Mutations: reading the request and leaving it, or taking one of yesterday.
func TestAdoptJobRunsOnOneRequest(t *testing.T) {
	work := t.TempDir()
	now := installNow
	if _, err := takeAdoptRequest(work, now); err == nil {
		t.Error("a job with no request")
	}
	req := mustJSON(t, adoptRequest{Run: "r", File: "/f", SHA256: "s", At: now.Format(time.RFC3339)})
	writeAt(t, filepath.Join(work, adoptRequestName), req)
	if _, err := takeAdoptRequest(work, now.Add(time.Minute)); err != nil {
		t.Errorf("a fresh request: %v", err)
	}
	if _, err := takeAdoptRequest(work, now.Add(time.Minute)); err == nil {
		t.Error("a request was taken twice")
	}
	writeAt(t, filepath.Join(work, adoptRequestName), req)
	if _, err := takeAdoptRequest(work, now.Add(adoptRequestAge+time.Second)); err == nil {
		t.Error("an old request")
	}
}
