// Package hostcli is the command line of the panel host tool, `ctrlz-host` (installed as /usr/local/sbin/ctrlz, p6-ops 9.7).
// This is its skeleton: the dispatch, the checks and the lock every command shares, and the two commands of package O4,
// `keys` and `root install`, and, from O10, `install`, `firewall apply`, `doctor`, `status` and `restore-closed`. The commands
// that are not built are rows of the table below that answer "not built yet" and name the package that builds them, so a package
// adds a row and a file and changes nothing here.
//
// Every command that changes the host runs as root on Ubuntu 24.04 (hostcheck), takes /run/ctrlz-host.lock (hostlock) and
// prints no secret: it prints key ids, which are public. Output goes to the terminal; run from a unit, the journal has it.
package hostcli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// Exit codes. The first four checks of hostcheck use 20 to 23.
const (
	ExitOK        = 0
	ExitFailed    = 1
	ExitUsage     = 2
	ExitNotBuilt  = 3
	ExitPartial   = 4  // done on disk, the services were not restarted
	ExitNotReady  = 5  // a rotation step refused because a node does not hold the root yet; nothing was changed
	ExitRestore   = 30 // a restore is open (restore_open)
	ExitLockBusy  = 31
	ExitNoConfirm = 32
)

// Default places on the panel host (p6-ops 3.3).
const (
	DefaultSecretsDir = "/srv/ctrlz/secrets"
	DefaultTrustDir   = "/etc/ctrlz/trust"
)

// ErrNotBuilt is what a seam answers until the package that owns it is built.
var ErrNotBuilt = errors.New("not built yet")

// Env is what a run reads from outside, replaced in tests.
type Env struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	Now            func() time.Time
	Rand           io.Reader
	// Facts reads the host; hostcheck.Local by default.
	Facts func() hostcheck.Facts

	SecretsDir  string
	TrustDir    string
	LockPath    string
	RestorePath string
	LockWait    time.Duration
	// TimerLockWait is how long a run a timer started (`backup run KIND --timer`) waits for the lock in place of LockWait (9.1, D31).
	TimerLockWait time.Duration

	// Recreate restarts the services that read the trust directory (hub, worker, admin) so they load the new root. It is a seam:
	// the compose runner belongs to O10 (hostops), which gives it here; until then it is nil and `root install` says it did the
	// part on disk and ends with ExitPartial.
	Recreate func(ctx context.Context, services []string) error

	// HubSPKI reads the hash of the key the hub shows on this host (`rotate hub-identity`); nil is the real dial of 127.0.0.1:9443.
	// Sleep is the pause between its tries; nil is time.Sleep. A test replaces both.
	HubSPKI func(ctx context.Context) ([]byte, error)
	Sleep   func(time.Duration)

	// NodeRoots reads the root version each node reports (`rotate policy`, p7 10.6). Nil is `ctrlz-admin trust --json` in the admin
	// container; a test replaces it.
	NodeRoots func(ctx context.Context) ([]trust.NodeRoot, error)

	// Ops are the seams of the commands of O10 (install, firewall, doctor, status). A nil field is the real host; a test or the lab
	// replaces one. ImportBundle, the import of 6.2 in this process, is the real one (bundleImpSeam) unless a test gives its own.
	Ops hostops.InstallEnv

	// Installer is what `install` runs after it has read its command line; nil is hostops.Install. It is a seam so a test can see the
	// config the command line made, the first admin's name among it, without a signed release and a host to install it on.
	Installer func(ctx context.Context, cfg hostops.InstallConfig, env hostops.InstallEnv) int

	// OSUpgrade adjusts the config of `os upgrade` before it runs, for a test (the package lock, the wait); nil is the real host.
	OSUpgrade func(*hostops.OSUpgradeConfig)

	// BundleImport adjusts the config of `bundle verify` and `bundle import` before it runs. It is for a test (the chown of a user that is
	// not root, a full disk); nil is the real host.
	BundleImport func(*hostops.BundleImportConfig)

	// AllowLab lets a root with the lab keys be installed: a lab build only.
	AllowLab bool

	// Backup are the seams of the backup commands of package A5 (p7-admin-ops 9); the zero value is the real host.
	Backup BackupDeps

	// Upgrade are the seams of `upgrade` and `rollback` (p7-admin-ops 10.9); the zero value is the real host.
	Upgrade UpgradeDeps

	// Adopt are the seams of `adopt` (p7-panel-convert); the zero value is the real host.
	Adopt AdoptDeps
}

func (e Env) withDefaults() Env {
	if e.Stdin == nil {
		e.Stdin = os.Stdin
	}
	if e.Stdout == nil {
		e.Stdout = os.Stdout
	}
	if e.Stderr == nil {
		e.Stderr = os.Stderr
	}
	if e.Now == nil {
		e.Now = appclock.Now
	}
	if e.Facts == nil {
		e.Facts = hostcheck.Local
	}
	if e.SecretsDir == "" {
		e.SecretsDir = DefaultSecretsDir
	}
	if e.TrustDir == "" {
		e.TrustDir = DefaultTrustDir
	}
	if e.LockPath == "" {
		e.LockPath = hostlock.DefaultPath
	}
	if e.RestorePath == "" {
		e.RestorePath = hostlock.DefaultRestorePath
	}
	if e.LockWait == 0 {
		e.LockWait = hostlock.TypedWait
	}
	if e.TimerLockWait == 0 {
		e.TimerLockWait = hostlock.TimerWait
	}
	e.AllowLab = e.AllowLab || trust.Lab
	return e
}

// handler runs one command. It returns an exit status.
type handler func(ctx context.Context, env Env, args []string) int

// commands is the table of 9.7. A command that is not built has a handler that says whose it is.
func commands() map[string]handler {
	return map[string]handler{
		"keys":   runKeys,
		"root":   runRoot,
		"rotate": runRotate,
		// The rotation of a key encryption key (p7-admin-ops 10.10.9; keyops.go); `keys status` and `keys declare-lost` are under keys.
		"rekey": runRekey,
		// O10: install (with --check and --restore), firewall apply, restore-closed (the ExecCondition of ctrlz-panel.service), doctor, status.
		"install":        runInstall,
		"firewall":       runFirewall,
		"restore-closed": runRestoreClosed,
		"doctor":         runDoctor,
		"status":         runStatus,
		// A5 and C1: the backup (p7-admin-ops 9.2 to 9.5) and the restore (9.6 to 9.10), `restore full --release` and the rehearsal of another release included (join of C1R and C3).
		"backup":  runBackup,
		"restore": runRestore,
		// B6: the host's wrapper of the console act of 5.8.
		"unlock-user": runUnlockUser,
		// ADMINVERBS: the console's commands that write a one-time password or change gateway credentials, run in a one-off admin container
		// (p7-admin-ops 10.10.2).
		"admin": runAdmin,
		// bundle verify and bundle import are the import of 6.2 (bundle.go); os upgrade is the os part of 7.3 on the panel host (osupgrade.go).
		"bundle": runBundle,
		"os":     runOS,
		// C3: the release upgrade and its way back (p7-admin-ops 10.9 items 4 and 5; upgrade.go).
		"upgrade":  runUpgrade,
		"rollback": runRollback,
		// The conversion of the hand-made panel (p7-panel-convert; adopt.go).
		"adopt": runAdopt,
	}
}

func notBuilt(name, pkg string) handler {
	return func(_ context.Context, env Env, _ []string) int {
		fmt.Fprintf(env.Stderr, "ctrlz-host %s: %v (package %s of P6)\n", name, ErrNotBuilt, pkg)
		return ExitNotBuilt
	}
}

// Run runs one command of the host tool and returns the exit status.
func Run(ctx context.Context, args []string, env Env) int {
	env = env.withDefaults()
	if len(args) == 0 {
		return usage(env)
	}
	h, ok := commands()[args[0]]
	if !ok {
		return usage(env)
	}
	return h(ctx, env, args[1:])
}

func usage(env Env) int {
	fmt.Fprintln(env.Stderr, "usage: ctrlz-host keys --out DIR | keys --new catalog [--out DIR]")
	fmt.Fprintln(env.Stderr, "       ctrlz-host root install [--yes] FILE")
	fmt.Fprintln(env.Stderr, "       ctrlz-host rotate policy [--out DIR] | --status | --cutover [--yes]")
	fmt.Fprintln(env.Stderr, "       ctrlz-host rotate backup-sign | rotate hub-identity [--yes]")
	fmt.Fprintln(env.Stderr, "       ctrlz-host keys status | keys declare-lost DOMAIN --key-number N")
	fmt.Fprintln(env.Stderr, "       ctrlz-host rekey DOMAIN [--yes] [--new-key] [--early] [--no-backup] [--new-root] [--end-claim-links]")
	fmt.Fprintln(env.Stderr, "       ctrlz-host install [--check|--restore] --root-hash H [--root FILE] --hub-host A,B [--panel-host H] [--admin-host H] [--admin-username NAME] [--profile mini|small|standard] [--ntp a,b|none] FILE")
	fmt.Fprintln(env.Stderr, "       ctrlz-host firewall apply | doctor | status | restore-closed")
	fmt.Fprintln(env.Stderr, "       ctrlz-host admin reset-password|reset-totp|unlock --user NAME | admin sms pending|confirm PROVIDER --hint H --fingerprint F|discard PROVIDER")
	fmt.Fprintln(env.Stderr, "       ctrlz-host backup run wal|base|clickhouse|nightly | status | verify | init | recipients | keygen | pull")
	fmt.Fprintln(env.Stderr, "       ctrlz-host restore full|abort|tenant|phone|rotate-endpoint|cleanup|rehearse (restore alone lists the flags)")
	fmt.Fprintln(env.Stderr, "       ctrlz-host bundle verify FILE | bundle import FILE")
	fmt.Fprintln(env.Stderr, "       ctrlz-host os upgrade FILE [--repair] [--yes]")
	fmt.Fprintln(env.Stderr, "       ctrlz-host upgrade FILE [--nodes-only] [--skip-node ID]... [--no-witness ID]... [--yes] | upgrade --abandon [--yes] | upgrade --status [--wait] | rollback [--yes]")
	fmt.Fprintln(env.Stderr, "       ctrlz-host adopt check FILE | adopt prepare FILE [--accept-drift SHA256] | adopt start FILE")
	fmt.Fprintln(env.Stderr, "       ctrlz-host adopt status [--wait] | adopt back [--dry-run] | adopt cleanup")
	return ExitUsage
}

// guarded runs body as a command that changes the host: the four first refusals, then the lock, and, when needRestoreClosed
// is set, the restore check (a command that starts services must not run over a half-restored database, p6-ops 9.7).
func guarded(ctx context.Context, env Env, name string, needRestoreClosed bool, body func() int) int {
	if r := hostcheck.Basic(env.Facts()); r != nil {
		fmt.Fprintf(env.Stderr, "ctrlz-host %s: %s\n", name, r.Reason)
		return r.Code
	}
	lock, err := hostlock.Acquire(ctx, env.LockPath, "ctrlz-host "+name, env.LockWait)
	if err != nil {
		fmt.Fprintf(env.Stderr, "ctrlz-host %s: %v\n", name, err)
		// Only a lock another command holds is "busy, try later": a wrapper reads 31 that way. A symlink at the lock path,
		// an unwritable /run or a cancelled context is a failure, and says so.
		var held *hostlock.HeldError
		if errors.As(err, &held) {
			return ExitLockBusy
		}
		return ExitFailed
	}
	defer lock.Release()
	// An open adopt run refuses every command that takes the lock (p7-panel-convert 6.4), the ones that run over an open restore too:
	// the host is half converted, and what they would read or write may be about to be moved. CheckRestore asks both files.
	check := hostlock.CheckRestore
	if !needRestoreClosed {
		check = func(restore string) error { return hostlock.CheckAdopt(hostlock.AdoptPath(restore)) }
	}
	if err := check(env.RestorePath); err != nil {
		fmt.Fprintf(env.Stderr, "ctrlz-host %s: %v\n", name, err)
		return ExitRestore
	}
	return body()
}
