package hostcli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// initNewFlags is what `backup init --new` was given (p7-admin-ops 9.4).
type initNewFlags struct {
	noChain             bool
	verifyKey, last, at string // at is --repo
}

// runBackupInitNew is `backup init --new`: the repository is moved aside and a new one starts under a new key (internal/hostops/backup,
// reinit.go). Every refusal of it happens before anything on the disk changes, and a run that was stopped is finished by running it again.
func runBackupInitNew(ctx context.Context, e Env, f initNewFlags) int {
	req := backup.ReinitRequest{NoChain: f.noChain, From: f.at}
	var err error
	if req.Last, err = parseLast(f.last); err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup init: %v\n", err)
		return ExitUsage
	}
	if f.verifyKey != "" {
		b, err := os.ReadFile(f.verifyKey)
		if err == nil {
			req.VerifyKeys, err = catalog.ParseVerifyKeys(b)
		}
		if err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host backup init: --verify-key: %v\n", err)
			return ExitFailed
		}
	}
	return guarded(ctx, e, "backup init", true, func() int {
		be, d := e.backupEnv("backup init")
		req.Group = func(ctx context.Context) (int, error) { return pullGroupKept(ctx, d) }
		req.Confirm = func(recipients string, restores []catalog.RestoreInfo) error {
			return confirmNoChain(e, recipients, restores)
		}
		req.ConfirmRecipients = func(was []string, now string) error { return confirmNewRecipients(e, was, now) }
		res, err := be.Reinit(ctx, req)
		if err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host backup init: %v\n", err)
			return ExitFailed
		}
		return sayReinit(e, res)
	})
}

// pullGroupKept is the group the repository is shared with by `backup init`, with --new or without. A server with no pull account (a new or a
// rebuilt one) gets it made; one that has it keeps it as it is, since an account that the operator disabled, say after the off-site machine was
// stolen, must not work again by a command that was not typed for it (`backup allow-pull` is).
func pullGroupKept(ctx context.Context, d BackupDeps) (int, error) {
	gid, err := d.PullGroup(ctx)
	switch {
	case errors.Is(err, backup.ErrNoPullAccount):
		return d.CreatePullAccount(ctx)
	case err != nil:
		return -1, fmt.Errorf("%w (`backup allow-pull` sets the account right)", err)
	}
	return gid, nil
}

// compareRecipients is how the owner gets the fingerprint of the file they keep offline (seal.Fingerprint).
const compareRecipients = "`sha256sum recipients.txt | cut -c1-16` on your offline copy"

// confirmNoChain shows what would be signed on the word of the database alone and returns nil only for a typed yes. The values are numbers,
// times and flag names; nothing of a tenant is in them.
func confirmNoChain(e Env, recipients string, restores []catalog.RestoreInfo) error {
	// There is no old chain to hold recipients.txt to, so the owner holds it to their own copy.
	fmt.Fprintf(e.Stdout, "The new backups are encrypted to the recipients.txt of this server, fingerprint %s. Compare it with %s.\n", recipients, compareRecipients)
	fmt.Fprintln(e.Stdout, "No old chain is used. These restores are recorded in the audit log of this database, and nothing else vouches for them:")
	if len(restores) == 0 {
		fmt.Fprintln(e.Stdout, "  none")
	}
	for _, r := range restores {
		to := r.To
		if to == "" {
			to = "the end of the WAL"
		}
		flags := strings.Join(r.Flags, ",")
		if flags == "" {
			flags = "none"
		}
		fmt.Fprintf(e.Stdout, "  promoted %s: timeline %d after %d at %s, stopped %s, restored to %s, flags %s, audit head %d\n",
			r.PromotedAt, r.Timeline, r.Parent, r.ForkLSN, r.StoppedAt, to, flags, r.HeadID)
	}
	fmt.Fprint(e.Stdout, "type `yes` to sign these lines and start a new repository: ")
	return typedYes(e)
}

// confirmNewRecipients is the question of a recipients.txt that not every old backup was encrypted to. was has the newest last.
func confirmNewRecipients(e Env, was []string, now string) error {
	fmt.Fprintln(e.Stdout, "recipients.txt on this server is not what all of the old backups were encrypted to:")
	fmt.Fprintf(e.Stdout, "  old backups, the newest last:  %s\n  this server:                   %s\n", strings.Join(was, ", "), now)
	fmt.Fprintf(e.Stdout, "Somebody who had this server could have put their own key there, and would then open every new backup. Compare with %s.\n", compareRecipients)
	fmt.Fprintln(e.Stdout, "To put yours back, answer `no`, then run `ctrlz backup recipients FILE` and this command again.")
	fmt.Fprint(e.Stdout, "type `yes` only if you changed the recipients yourself: ")
	return typedYes(e)
}

// typedYes returns nil only for the word yes on standard input.
func typedYes(e Env) error {
	var in io.Reader = strings.NewReader("")
	if e.Stdin != nil {
		in = e.Stdin
	}
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && line == "" {
		return errors.New("no answer; nothing changed")
	}
	if strings.TrimSpace(line) != "yes" {
		return errors.New("the answer was not `yes`; nothing changed")
	}
	return nil
}

// sayReinit prints what was done and what only the operator can do: keep the new verify key, and move the off-site machine to the new chain.
func sayReinit(e Env, res backup.ReinitResult) int {
	if res.Resumed {
		fmt.Fprintln(e.Stdout, "an earlier `backup init --new` had not finished; it was finished with what that run had judged")
	}
	if res.Retired != "" {
		fmt.Fprintf(e.Stdout, "the old repository is now %s; nothing is added to it and its objects only age\n", res.Retired)
	}
	fmt.Fprintf(e.Stdout, "the new repository starts with %d restore lines\n", res.Restores)
	fmt.Fprintf(e.Stdout, "its backups are encrypted to the recipients with fingerprint %s: compare it with %s\n", res.Recipients, compareRecipients)
	code := ExitOK
	if res.BaseErr != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup init: the first base failed: %v. There is no recovery window in the new repository until a base: run `ctrlz backup run base`\n", res.BaseErr)
		code = ExitFailed
	} else {
		fmt.Fprintf(e.Stdout, "base %s, timeline %d\n", res.Base.Object, res.Base.Timeline)
	}
	if res.SecretsErr != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup init: the secrets set was not written and is tried again by the minute run: %v\n", res.SecretsErr)
	}
	fmt.Fprintln(e.Stdout, "keep this verify key with the identities, off this server. It takes the place of the old one:")
	fmt.Fprint(e.Stdout, res.VerifyPub)
	fmt.Fprintln(e.Stdout, "On the off-site machine: keep the old verify.pub under another name (it reads the old copy), write the new key alone into the file")
	fmt.Fprintln(e.Stdout, "the pull is given, and run `ctrlz-host backup pull --from HOST --dir DIR --verify-key FILE --accept chain`, then one pull. Until then")
	fmt.Fprintln(e.Stdout, "its pulls stop and delete nothing. A server that a restore rebuilt needs `ctrlz backup allow-pull` first.")
	fmt.Fprintln(e.Stdout, "If that pull then says that the recipients changed, and you did not change them, stop: treat the server as broken into.")
	fmt.Fprintln(e.Stdout, "The new repository has no analytics backup until the next `ctrlz backup run clickhouse`.")
	return code
}
