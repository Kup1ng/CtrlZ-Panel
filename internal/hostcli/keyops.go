package hostcli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/keyops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
)

// `ctrlz keys status`, `ctrlz keys declare-lost` and `ctrlz rekey` (p7-admin-ops 10.10.9): the key encryption keys of AUTH 8 on
// the host. What they decide is in package keyops; here are the command lines, the refusals every command shares and the exit codes.

// The exit codes of `keys status`, for a script; `rekey` answers ExitKeysPending too when it had to keep an older key.
const (
	// ExitKeysPending: a rotation is not finished; `keys status` says what to run or until when to wait.
	ExitKeysPending = 13
	// ExitKeysMissing: a stored value names a key that is not there, or a key file is missing or damaged.
	ExitKeysMissing = 14
)

func keysUsage(e Env) int {
	fmt.Fprintln(e.Stderr, "usage: ctrlz-host keys status")
	fmt.Fprintln(e.Stderr, "       ctrlz-host keys declare-lost DOMAIN --key-number N")
	fmt.Fprintln(e.Stderr, "       ctrlz-host rekey DOMAIN [--yes] [--new-key] [--early] [--no-backup] [--new-root] [--end-claim-links]")
	fmt.Fprintln(e.Stderr, "domains: "+strings.Join(keyring.Domains(), " "))
	return ExitUsage
}

// keyHost is the World the key commands work on: the secrets directory, the counts of the database and the verbs of the release.
func (e Env) keyHost(command string) keyops.Host {
	d := e.backupDeps()
	return keyops.Host{
		Run: d.Run, BackupScript: d.Script, SecretsDir: e.SecretsDir, OpsDir: d.Paths.Ops, Stdout: e.Stdout, Clock: e.Now,
		Secrets: func(ctx context.Context) (bool, error) {
			be, _ := e.backupEnv(command)
			if be.NeverInitialised() {
				return false, nil
			}
			return true, be.SecretsNow(ctx)
		},
	}
}

// openUpgrade refuses a change of the keys or of the root while an upgrade or a rollback is not finished: it would start containers of
// the other release over key files it did not see, its own steps recreate the containers these commands recreate, and it verifies both
// releases by the installed root. The way out it names is the one that the open run takes.
func (e Env) openUpgrade() error {
	st, err := hostops.UpgradeStateStore{Dir: e.backupDeps().Paths.Ops}.Read()
	if err != nil {
		return fmt.Errorf("whether an upgrade is open cannot be told: %w", err)
	}
	if st != nil && !st.Ended {
		if st.Kind == string(opsrec.KindRollback) {
			return errors.New("a rollback is open: finish it (`sudo ctrlz rollback`) or give it up (`sudo ctrlz upgrade --abandon`) first; nothing was changed")
		}
		return errors.New("an upgrade is open: finish it (`sudo ctrlz upgrade FILE`) or give it up (`sudo ctrlz upgrade --abandon`) first; nothing was changed")
	}
	return nil
}

// runKeysStatus is `keys status`: it reads only, so it takes no lock and runs while another command holds it.
func runKeysStatus(ctx context.Context, env Env, args []string) int {
	if len(args) != 0 {
		return keysUsage(env)
	}
	if r := hostcheck.Basic(env.Facts()); r != nil {
		fmt.Fprintf(env.Stderr, "ctrlz-host keys status: %s\n", r.Reason)
		return r.Code
	}
	rep := keyops.Inspect(ctx, env.keyHost("keys status"))
	rep.Write(env.Stdout)
	switch rep.Class() {
	case keyops.ClassOK:
		return ExitOK
	case keyops.ClassPending:
		return ExitKeysPending
	case keyops.ClassMissing:
		return ExitKeysMissing
	}
	return ExitFailed
}

// runKeysLost is `keys declare-lost DOMAIN --key-number N`. It has no --yes: what it gives up cannot be brought back, so the
// operator reads what goes and types the domain and the number.
func runKeysLost(ctx context.Context, env Env, args []string) int {
	fs := flag.NewFlagSet("keys declare-lost", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var number int
	fs.IntVar(&number, "key-number", 0, "")
	pos, err := parseAny(fs, args)
	if err != nil || len(pos) != 1 || !keyring.ValidDomain(pos[0]) || number < 1 || number > 65535 {
		return keysUsage(env)
	}
	return guarded(ctx, env, "keys declare-lost", true, func() int {
		fail := func(code int, err error) int {
			fmt.Fprintf(env.Stderr, "ctrlz-host keys declare-lost: %v\n", err)
			return code
		}
		if err := env.openUpgrade(); err != nil {
			return fail(ExitNotReady, err)
		}
		w := env.keyHost("keys declare-lost")
		loss, err := keyops.PlanLoss(ctx, w, pos[0], uint16(number))
		if err != nil {
			return fail(ExitFailed, err)
		}
		if !loss.Finished {
			for _, l := range loss.Plan {
				fmt.Fprintln(env.Stdout, l)
			}
			if !typedPhrase(env, bufio.NewReader(io.LimitReader(env.Stdin, 256)), loss.Phrase) {
				return fail(ExitNoConfirm, errors.New("the answer was not that line; nothing changed"))
			}
		}
		var refusal *keyops.Refusal
		switch err := keyops.GiveUp(ctx, w, loss, env.Stdout); {
		case errors.As(err, &refusal):
			return fail(ExitFailed, err)
		case err != nil:
			return fail(ExitPartial, err)
		}
		return ExitOK
	})
}

// typedPhrase asks for the one line that names what is about to be lost. A plain yes, or the answer to another question, is not it.
func typedPhrase(env Env, in *bufio.Reader, phrase string) bool {
	fmt.Fprintf(env.Stdout, "To go on, type: %s\n> ", phrase)
	line, err := in.ReadString('\n')
	return (err == nil || line != "") && strings.TrimSpace(line) == phrase
}

// runRekey is `ctrlz rekey DOMAIN`.
func runRekey(ctx context.Context, env Env, args []string) int {
	fs := flag.NewFlagSet("rekey", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var o keyops.Options
	var yes bool
	fs.BoolVar(&yes, "yes", false, "")
	fs.BoolVar(&o.NewKey, "new-key", false, "")
	fs.BoolVar(&o.Early, "early", false, "")
	fs.BoolVar(&o.NoBackup, "no-backup", false, "")
	fs.BoolVar(&o.NewRoot, "new-root", false, "")
	fs.BoolVar(&o.EndClaimLinks, "end-claim-links", false, "")
	pos, err := parseAny(fs, args)
	if err != nil || len(pos) != 1 || !keyring.ValidDomain(pos[0]) {
		return keysUsage(env)
	}
	o.Domain, o.Out = pos[0], env.Stdout
	// The backup of the secrets writes into the repository, whose files another account reads.
	defer hostops.StandardUmask()()
	return guarded(ctx, env, "rekey", true, func() int {
		fail := func(code int, err error) int {
			fmt.Fprintf(env.Stderr, "ctrlz-host rekey: %v\n", err)
			return code
		}
		if err := env.openUpgrade(); err != nil {
			return fail(ExitNotReady, err)
		}
		// One reader for both questions: a second one over the same input would not see what the first had buffered.
		in := bufio.NewReader(io.LimitReader(env.Stdin, 512))
		o.Confirm = func(plan []string) (bool, error) {
			fmt.Fprintf(env.Stdout, "rekey %s will:\n", o.Domain)
			for _, l := range plan {
				fmt.Fprintln(env.Stdout, "  - "+l)
			}
			if yes {
				return true, nil
			}
			return confirmFrom(env, in, "Go on?")
		}
		o.ConfirmPhrase = func(phrase string) (bool, error) { return typedPhrase(env, in, phrase), nil }
		out, err := keyops.Rekey(ctx, env.keyHost("rekey"), o)
		var refusal *keyops.Refusal
		switch {
		case errors.Is(err, keyops.ErrDeclined):
			return fail(ExitNoConfirm, err)
		case errors.As(err, &refusal):
			return fail(ExitFailed, err)
		case err != nil:
			return fail(ExitPartial, fmt.Errorf("%w. Run the same `sudo ctrlz rekey %s` command again, with the same options: it carries on where this stopped", err, o.Domain))
		case !out.Done():
			return ExitKeysPending
		}
		return ExitOK
	})
}
