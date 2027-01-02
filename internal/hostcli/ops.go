package hostcli

import (
	"context"
	"crypto/ed25519"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostexec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// The commands of package O10 (p6-ops 9.3, 9.4, 9.5, 9.7). Each reads its seams from Env.Ops, whose zero value is the real host: a
// nil field is filled here with the real reader, so a test replaces one seam and leaves the rest.

// opsEnv fills the real seams. It reads nothing until a seam is called.
func opsEnv(e Env) hostops.InstallEnv {
	o := e.Ops
	realHost := o.Run == nil
	if o.Run == nil {
		o.Run = hostexec.Runner{}
	}
	// The install records its run through the admin container. Only the real host does: a test that gives its own Run counts the programs
	// it is asked to start and gives its own recorder when it wants one.
	if o.Rec == nil && realHost {
		o.Rec = backup.AdminRecorder{Run: o.Run, Pending: backup.DefaultPaths().Ops + "/pending"}
	}
	if o.Compose == nil {
		o.Compose = hostexec.Compose{Run: o.Run}
	}
	if o.Out == nil {
		o.Out = e.Stdout
	}
	if o.Now == nil {
		o.Now = e.Now
	}
	run := o.Run
	if o.Facts == nil {
		o.Facts = func(ctx context.Context) (hostcheck.InstallFacts, error) {
			return hostops.ReadInstallFacts(ctx, run, "")
		}
	}
	if o.Net == nil {
		o.Net = func(ctx context.Context) (hostops.NetState, error) { return hostops.ReadNet(ctx, run) }
	}
	if o.Neighbours == nil {
		o.Neighbours = func(ctx context.Context, iface string) (map[netip.Addr]string, error) {
			return hostops.ReadNeighbours(ctx, run, iface)
		}
	}
	if o.Interfaces == nil {
		o.Interfaces = hostexec.Interfaces
	}
	if o.SecretsPublic == nil {
		o.SecretsPublic = secretsPublic
	}
	if o.MemKiB == 0 {
		if b, err := os.ReadFile("/proc/meminfo"); err == nil {
			o.MemKiB = hostops.ParseMemTotalKiB(string(b))
		}
	}
	if o.Paths.Opt == "" {
		o.Paths = hostops.DefaultInstallPaths()
		o.Paths.Secrets = e.SecretsDir
		o.Paths.Trust = e.TrustDir
	}
	// The import of 6.2 in this process: the same code `bundle import` runs, so step 6 of the install and the command can not disagree about
	// a file. They differ in one rule about the inbox (hostops InstallSeam).
	if o.ImportBundle == nil {
		o.ImportBundle = bundleImpSeam(o)
	}
	o.AllowLab = o.AllowLab || e.AllowLab
	return o
}

// secretsPublic derives the public halves of this host's policy_key and catalog_key from the private files, as `root install` does:
// a *_pub file left stale by a stop between two renames must not decide what a root has to name.
func secretsPublic(dir string) (policy, catalog ed25519.PublicKey, err error) {
	read := func(name string) (ed25519.PublicKey, error) {
		raw, err := trust.ReadKeyFile(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		priv, err := trust.ParsePrivate(raw)
		if err != nil {
			return nil, err
		}
		return trust.PublicOf(priv), nil
	}
	if policy, err = read(policyKey); err != nil {
		return nil, nil, err
	}
	if catalog, err = read(catalogKey); err != nil {
		return nil, nil, err
	}
	return policy, catalog, nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// runInstall is `install`, `install --check` and `install --restore` (9.3). --check reads only and takes no lock; the others take the
// lock of 9.7, and a restore may be open for the second only: it is what prepares the server a restore then fills.
func runInstall(ctx context.Context, e Env, args []string) int {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var cfg hostops.InstallConfig
	var hubs, ntp string
	fs.StringVar(&cfg.RootHash, "root-hash", "", "")
	fs.StringVar(&cfg.RootFile, "root", "", "")
	fs.StringVar(&hubs, "hub-host", "", "")
	fs.StringVar(&cfg.PanelHost, "panel-host", "", "")
	fs.StringVar(&cfg.AdminHost, "admin-host", "", "")
	var adminName string
	fs.StringVar(&adminName, "admin-username", "", "")
	fs.StringVar(&cfg.Profile, "profile", "", "")
	fs.StringVar(&ntp, "ntp", "", "")
	fs.BoolVar(&cfg.CheckOnly, "check", false, "")
	fs.BoolVar(&cfg.Restore, "restore", false, "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		return usage(e)
	}
	cfg.Archive = fs.Arg(0)
	cfg.HubHosts, cfg.NTP = splitList(hubs), splitList(ntp)
	if cfg.RootHash == "" {
		fmt.Fprintln(e.Stderr, "ctrlz-host install: --root-hash is required: the sha256 of root.json, read off the offline machine")
		return ExitUsage
	}
	if cfg.Profile != "" && !hostcheck.KnownProfile(cfg.Profile) {
		fmt.Fprintln(e.Stderr, "ctrlz-host install: --profile is mini, small or standard")
		return ExitUsage
	}
	// Two sites of one name are no Caddyfile, and domain-apply refuses these hosts later: say it now, before anything changes.
	if cfg.PanelHost != "" && cfg.AdminHost == certcheck.ClaimHost(cfg.PanelHost) {
		fmt.Fprintln(e.Stderr, "ctrlz-host install: --admin-host is the name the claim link is served on (verify. and the domain of --panel-host); choose another")
		return ExitUsage
	}
	if !cfg.CheckOnly && !cfg.Restore && len(cfg.HubHosts) == 0 {
		fmt.Fprintln(e.Stderr, "ctrlz-host install: --hub-host is required: the addresses or names the nodes reach the hub by")
		return ExitUsage
	}
	install := e.Installer
	if install == nil {
		install = hostops.Install
	}
	run := func() int { return install(ctx, cfg, opsEnv(e)) }
	if cfg.CheckOnly {
		return run()
	}
	if !cfg.Restore {
		// The first admin's username (p7-admin-ops 10.10.1): read here, before step 1 and the lock, so a missing or refused name changes
		// nothing. A user who is not root gets the code of Basic and is never asked: guarded() runs Basic again, which is harmless.
		if r := hostcheck.Basic(e.Facts()); r != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host install: %s\n", r.Reason)
			return r.Code
		}
		name, code := adminUsername(ctx, e, adminName)
		if code != ExitOK {
			return code
		}
		cfg.AdminUsername = name
	}
	return guarded(ctx, e, "install", !cfg.Restore, run)
}

// runFirewall is `firewall apply` (9.5). It takes its own lock and never the host lock for the whole run: it runs inside every start
// of Docker and must repair a table during a backup or a restore.
func runFirewall(ctx context.Context, e Env, args []string) int {
	if len(args) != 1 || args[0] != "apply" {
		return usage(e)
	}
	if r := hostcheck.Basic(e.Facts()); r != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host firewall apply: %s\n", r.Reason)
		return r.Code
	}
	o := opsEnv(e)
	_, relErr := os.Lstat(filepath.Join(o.Paths.Opt, "current"))
	fw := hostops.FirewallEnv{
		Paths: o.Paths.Firewall, Run: o.Run, Now: o.Now, Lab: o.AllowLab, Release: relErr == nil, Interfaces: o.Interfaces, Acquire: o.Acquire,
		Log: func(s string) { fmt.Fprintln(e.Stderr, "ctrlz firewall: "+s) },
	}
	if relErr == nil {
		// Before the first install there is no script and no worker: the table alone is applied.
		c := hostexec.Compose{Run: o.Run}
		fw.WorkerCreated, fw.Recreate = c.WorkerCreated, c.RecreateWorker
	}
	return hostops.ApplyFirewall(ctx, fw)
}

// runRestoreClosed is the ExecCondition of ctrlz-panel.service: 0 when no restore is open, ExitRestore (30) when one is, so a boot
// during a restore starts nothing (9.7). systemd reads 1 to 254 from a condition as "do not start", and no failed unit.
func runRestoreClosed(_ context.Context, e Env, _ []string) int {
	if err := hostlock.CheckRestore(e.RestorePath); err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz restore-closed: %v\n", err)
		return ExitRestore
	}
	return ExitOK
}

// runDoctor is `doctor` (9.4): one line per row, and exit 1 when a row fails. It reads only and takes no lock.
func runDoctor(ctx context.Context, e Env, args []string) int {
	if len(args) != 0 {
		return usage(e)
	}
	o := opsEnv(e)
	bad := 0
	for _, c := range hostops.Doctor(ctx, hostops.DoctorEnv{Paths: o.Paths, Run: o.Run, Compose: o.Compose, Now: o.Now}) {
		mark := "ok  "
		if !c.OK {
			mark, bad = "FAIL", bad+1
		}
		fmt.Fprintf(e.Stdout, "%s %-22s %s\n", mark, c.Name, c.Detail)
	}
	if bad > 0 {
		return ExitFailed
	}
	return ExitOK
}

// runStatus is `status` (9.7): the versions, the root version and whether kek_root is on this host. It reads only.
func runStatus(_ context.Context, e Env, args []string) int {
	if len(args) != 0 {
		return usage(e)
	}
	o := opsEnv(e)
	cur := "(none)"
	if t, err := os.Readlink(filepath.Join(o.Paths.Opt, "current")); err == nil {
		cur = filepath.Base(t)
	}
	fmt.Fprintf(e.Stdout, "release: %s\n", cur)
	if v, err := trust.ReadVersions(e.TrustDir); err == nil {
		fmt.Fprintf(e.Stdout, "versions: panel %s, node bundle %d, os_debs %d\n", orNone(v.Panel), v.Node, v.OSDebs)
	} else {
		fmt.Fprintln(e.Stdout, "versions: not readable")
	}
	if r, err := trust.ReadRootFile(filepath.Join(e.TrustDir, trust.RootFile)); err == nil {
		fmt.Fprintf(e.Stdout, "root: version %d\n", r.Version)
	} else {
		fmt.Fprintln(e.Stdout, "root: not installed")
	}
	if _, err := os.Lstat(filepath.Join(e.SecretsDir, "kek_root")); err == nil {
		fmt.Fprintln(e.Stdout, "kek_root: on this host (copy it to offline media and delete it here)")
	} else {
		fmt.Fprintln(e.Stdout, "kek_root: not on this host")
	}
	// The same detail as the doctor row: counts and ages, no file name of a run. Nothing is removed here.
	fmt.Fprintf(e.Stdout, "one-time passwords: %s\n", o.AdminOTP().Detail())
	// An upgrade or a rollback that is open, or that ended other than well (p7-admin-ops 10.11.6).
	if st, err := upgradeView(e).State.Read(); err != nil {
		fmt.Fprintf(e.Stdout, "upgrade: %v\n", err)
	} else if line := hostops.UpgradeStatusLine(st); line != "" {
		fmt.Fprintln(e.Stdout, line)
	}
	return ExitOK
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}
