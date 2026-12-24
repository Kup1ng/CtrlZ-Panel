package hostcli

import (
	"context"
	"crypto/ed25519"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/phone"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/tenant"
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
	"github.com/google/uuid"
)

// `ctrlz-host restore tenant`, `restore phone` and `restore rotate-endpoint` (p7-admin-ops 9.9, 9.7, 9.6 step 10). Each runs with the lock of
// the host tool and only while no restore of everything is open: a tenant restore over a half-restored database would copy into it.

// onlyFlag collects the repeated --only.
type onlyFlag []tenant.Only

func (o *onlyFlag) String() string { return fmt.Sprint(len(*o)) }
func (o *onlyFlag) Set(v string) error {
	p, err := tenant.ParseOnly(v)
	if err != nil {
		return err
	}
	*o = append(*o, p)
	return nil
}

// rotator gives the real host the one method that finishing a rotation needs.
type rotator struct{ live *restore.RealHost }

func (r rotator) Rotate(ctx context.Context, items []string, save func([]string) error) ([]string, error) {
	return r.live.RotateEndpoints(ctx, items, save)
}

// phoneReal is the live database and the audit note of `restore phone`.
type phoneReal struct {
	live *restore.RealHost
	rec  backup.AdminRecorder
}

func (p phoneReal) Live(ctx context.Context, s string) (string, error) { return p.live.Live(ctx, s) }
func (p phoneReal) Note(ctx context.Context, f map[string]string) error {
	return p.rec.NoteErr(ctx, "user.phone_settled", f)
}

func runRestoreTenant(ctx context.Context, e Env, d RestoreDeps, args []string) int {
	fs := flag.NewFlagSet("restore tenant", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	tn := fs.String("tenant", "", "the tenant's id")
	to := fs.String("to", "", "the point in time, RFC 3339 UTC")
	dry := fs.Bool("dry-run", false, "report what would be copied and change nothing")
	noSignIn := fs.Bool("accept-no-sign-in", false, "bring a gone account back although no SMS gateway can send its users a login code")
	idfile := fs.String("identity", "", "the owner's age identity file, - for standard input")
	last := fs.String("last", "", "LINE:HASH, the newest catalog line the owner trusts; nothing after it is read")
	vkey := fs.String("verify-key", "", "the owner's verify.pub")
	var only onlyFlag
	fs.Var(&only, "only", "profile:ID, rules:PROFILE or endpoint:ID, repeatable")
	undo := &reasonFlag{name: "undo-erasure"}
	fs.Var(undo, "undo-erasure", "REASON")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		if err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host restore tenant: %v\n", err)
		}
		return restoreUsage(e)
	}
	id, err := uuid.Parse(*tn)
	if err != nil || id == uuid.Nil || id.String() != *tn {
		fmt.Fprintln(e.Stderr, "ctrlz-host restore tenant: --tenant is the account's id")
		return ExitUsage
	}
	anchor, lerr := parseLast(*last)
	if lerr != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host restore tenant: %v\n", lerr)
		return ExitUsage
	}
	target, err := time.Parse(catalog.TimeLayout, *to)
	if err != nil {
		fmt.Fprintln(e.Stderr, "ctrlz-host restore tenant: --to is a UTC time such as 2026-12-01T10:00:00Z")
		return ExitUsage
	}
	opts := tenant.Options{Tenant: id, Only: only, UndoErasure: undo.set, Reason: undo.reason, DryRun: *dry, AcceptNoSignIn: *noSignIn, Out: e.Stdout}
	return guarded(ctx, e, "restore tenant", true, func() int {
		be, bd := e.backupEnv("restore tenant")
		var keys []ed25519.PublicKey
		if *vkey != "" {
			b, err := os.ReadFile(*vkey)
			if err == nil {
				keys, err = catalog.ParseVerifyKeys(b)
			}
			if err != nil {
				fmt.Fprintf(e.Stderr, "ctrlz-host restore tenant: %v\n", err)
				return ExitFailed
			}
		} else if keys, err = be.LocalKeys(); err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host restore tenant: %v\n", err)
			return ExitFailed
		}
		rep, err := be.Verify(ctx, keys, anchor, false)
		if err != nil || !rep.OK() {
			if err != nil {
				fmt.Fprintf(e.Stderr, "ctrlz-host restore tenant: %v\n", err)
			}
			for _, p := range rep.Problems {
				fmt.Fprintln(e.Stderr, "problem: "+p)
			}
			return ExitFailed
		}
		sayAnchor(e.Stdout, anchor, rep)
		lines := rep.Chain.Lines
		in := restore.Inputs{Lines: lines, To: target, Exists: func(l catalog.Line) bool {
			_, err := os.Lstat(filepath.Join(bd.Paths.Repo, filepath.FromSlash(catalog.ObjectPath(l))))
			return err == nil
		}}
		plan, err := restore.Choose(in)
		if err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host restore tenant: %v\n", err)
			return ExitFailed
		}
		if err := restore.VerifyObjects(bd.Paths.Repo, lines, plan); err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host restore tenant: %v\n", err)
			return ExitFailed
		}
		printPlan(e, plan, nil)
		getID := d.Identities
		if getID == nil {
			getID = readIdentities
		}
		ids, err := getID(*idfile, e.Stdin)
		if err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host restore tenant: %v\n", err)
			return ExitFailed
		}
		live := d.realHost(be, bd, lines, e.Stdout)
		cfg := restore.Config{Repo: bd.Paths.Repo, Ops: bd.Paths.Ops, Identities: ids, Now: e.Now, ScratchSpace: scratchSpace(d.Preflight)}
		// A tenant restore stops no service, so the note goes through the running admin container, not a one-off one.
		rec := backup.AdminRecorder{Run: bd.Run, Pending: filepath.Join(bd.Paths.Ops, "pending")}
		var h tenant.Host
		if d.TenantHost != nil {
			h = d.TenantHost(live, cfg, plan, lines, rec)
		} else {
			h = tenant.New(live, cfg, plan, lines, rec)
		}
		opts.Ops = bd.Paths.Ops
		var counts tenant.Counts
		opts.Counts = &counts
		started := e.Now()
		runErr := tenant.Run(ctx, h, opts)
		if !opts.DryRun {
			// The record of the run is for the page and the alerts (9.11); a failure to write it never changes the outcome of the restore.
			detail := backup.RunDetail{"inserted": counts.Inserted, "refused": counts.Refused, "erasure": opts.UndoErasure, "only": len(opts.Only)}
			if rerr := be.RecordRun(ctx, opsrec.KindTenantRestore, started, runErr, detail); rerr != nil {
				fmt.Fprintln(e.Stderr, "ctrlz-host restore tenant: the run record was not written")
			}
		}
		if runErr != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host restore tenant: %v\n", runErr)
			return ExitFailed
		}
		return ExitOK
	})
}

func runRestorePhone(ctx context.Context, e Env, d RestoreDeps, args []string) int {
	if len(args) != 1 {
		return restoreUsage(e)
	}
	id, err := uuid.Parse(args[0])
	if err != nil || id == uuid.Nil || id.String() != args[0] {
		fmt.Fprintln(e.Stderr, "ctrlz-host restore phone: the argument is the account's id")
		return ExitUsage
	}
	return guarded(ctx, e, "restore phone", true, func() int {
		be, bd := e.backupEnv("restore phone")
		live := d.realHost(be, bd, nil, e.Stdout)
		rec := backup.AdminRecorder{Run: bd.Run, Pending: filepath.Join(bd.Paths.Ops, "pending")}
		var h phone.Host = phoneReal{live: live, rec: rec}
		if d.PhoneHost != nil {
			h = d.PhoneHost(live, rec)
		}
		if err := phone.Settle(ctx, h, id, e.Stdin, e.Stdout); err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host %v\n", err)
			return ExitFailed
		}
		return ExitOK
	})
}

// runRestoreRotate is the host door of 9.9: the rotation that a `restore tenant` run did not finish (tenant-restore.json). The list that a
// restore of everything left in restore.json is not read here: the command is refused while restore.json is open, and `restore full --resume` finishes that list.
func runRestoreRotate(ctx context.Context, e Env, d RestoreDeps, args []string) int {
	if len(args) != 0 {
		return restoreUsage(e)
	}
	return guarded(ctx, e, "restore rotate-endpoint", true, func() int {
		be, bd := e.backupEnv("restore rotate-endpoint")
		live := d.realHost(be, bd, nil, e.Stdout)
		n, err := tenant.FinishRotation(ctx, rotator{live}, bd.Paths.Ops, e.Stdout)
		if err != nil || n > 0 {
			if err == nil {
				err = fmt.Errorf("%d Endpoints are still to rotate", n)
			}
			fmt.Fprintf(e.Stderr, "ctrlz-host restore rotate-endpoint: %v\n", err)
			return ExitFailed
		}
		fmt.Fprintln(e.Stdout, "nothing is left to rotate")
		return ExitOK
	})
}
