package hostcli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubpki"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// `ctrlz rotate hub-identity` (p7-admin-ops 9.4): after a panel server was stolen or broken into, `restore full` puts the backed-up
// secrets back, the hub's own keys among them, and every node that enrols again would pin keys the thief holds. This command makes
// them again, before any node enrols.
//
// It is a command and not a step of the restore because the restore cannot know why the old server is gone. A server that only
// broke keeps its keys, so that its nodes carry on without anyone touching them.
//
// It ends well only when the hub, asked on this host, shows the key this run made: that key did not exist before the run, so it is
// not the one of any backup. A run that stops anywhere is finished by running it again, which makes the whole set anew.

// The hub's trust keys in the secrets directory, as scripts/gen-secrets.sh names them. The Compose file mounts them in the hub alone.
const (
	nodeCAKeyFile = "node_ca_key"
	nodeCAPEMFile = "node_ca_pem"
	hubTLSKeyFile = "hub_tls_key"
	zoneCAKeyFile = "zone_ca_key"
	blockRootFile = "block_root_key"
)

// How long the restarted hub has to show its new key: it writes its certificate rows and the block page roots' first pass at start.
const (
	hubShowTries = 60
	hubShowEvery = 2 * time.Second
)

func runRotateHubIdentity(ctx context.Context, env Env, args []string) int {
	fs := flag.NewFlagSet("rotate hub-identity", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var yes bool
	fs.BoolVar(&yes, "yes", false, "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return rotateUsage(env)
	}
	// A restore in progress is still putting keys in place (9.6 step 4), and would overwrite these.
	return guarded(ctx, env, "rotate hub-identity", true, func() int {
		code, err := rotateHubIdentity(ctx, env, yes)
		if err != nil {
			fmt.Fprintf(env.Stderr, "ctrlz-host rotate hub-identity: %v\n", err)
		}
		return code
	})
}

func rotateHubIdentity(ctx context.Context, env Env, yes bool) (int, error) {
	if _, err := os.Stat(filepath.Join(env.SecretsDir, hubTLSKeyFile)); err != nil {
		return ExitFailed, fmt.Errorf("this host has no %s, so it is not a panel with its secrets in place: %w", hubTLSKeyFile, err)
	}
	// Keys that no hub loads change nothing, so a tool that cannot restart the hub does not start.
	if env.Recreate == nil {
		return ExitFailed, fmt.Errorf("the hub cannot be restarted from here (%v), so nothing was changed", ErrNotBuilt)
	}
	fmt.Fprintln(env.Stdout, "this makes new keys for the hub: its TLS key, the node CA, the private zone CA and the block page root key, and restarts it.")
	fmt.Fprintln(env.Stdout, "Every node then refuses this panel until it is installed again and enrolled again, and every device that trusts a private root of this panel needs the new one.")
	if !yes {
		ok, err := confirm(env, "Replace the hub's keys?")
		if err != nil {
			return ExitFailed, err
		}
		if !ok {
			fmt.Fprintln(env.Stdout, "not changed")
			return ExitNoConfirm, nil
		}
	}
	// The chained log first, and nothing changes when it cannot be written (rule console-state-change-is-audited): the keys every node
	// and device trusts are replaced only with a row that says so.
	d := env.backupDeps()
	rec := backup.AdminRecorder{Run: d.Run, Pending: filepath.Join(d.Paths.Ops, "pending")}
	if err := rec.NoteErr(ctx, "key.hub_identity_rotated", nil); err != nil {
		return ExitFailed, errors.New("the audit note was not written, so nothing was changed (is the admin container up?)")
	}
	random := env.Rand
	if random == nil {
		random = rand.Reader
	}
	keys, err := hubpki.NewTrustKeys(random, env.Now())
	defer keys.Wipe()
	if err != nil {
		return ExitFailed, fmt.Errorf("nothing was changed: %w", err)
	}
	// 0444 like every secret of the directory (the directory, 0700, keeps them private). The old keys are not kept aside: they are the
	// ones that may be in a thief's hands, and the backups taken before now still hold them.
	for _, f := range []struct {
		name string
		data []byte
	}{
		{nodeCAKeyFile, keys.NodeCAKey.Reveal()},
		{nodeCAPEMFile, keys.NodeCAPEM},
		{hubTLSKeyFile, keys.HubTLSKey.Reveal()},
		{zoneCAKeyFile, keys.ZoneCAKey.Reveal()},
		{blockRootFile, keys.BlockRoot.Reveal()},
	} {
		if err := trust.Replace(filepath.Join(env.SecretsDir, f.name), f.data, 0o444); err != nil {
			return ExitPartial, fmt.Errorf("writing %s: %w. Some keys are replaced and some are not: run this again before any node enrols", f.name, err)
		}
	}
	if err := env.Recreate(ctx, []string{"hub"}); err != nil {
		return ExitPartial, fmt.Errorf("the new keys are in place but the hub was not restarted: run this again before any node enrols: %w", err)
	}
	if err := hubShows(ctx, env, keys.HubPin); err != nil {
		return ExitPartial, fmt.Errorf("the hub does not show its new key: enrol no node, see the log of the hub and run this again: %w", err)
	}
	fmt.Fprintf(env.Stdout, "the hub was restarted and shows its new key (pin %s). Use no install command made before now: it carries the old pin.\n", base64.StdEncoding.EncodeToString(keys.HubPin))
	code := ExitOK
	be, _ := env.backupEnv("rotate hub-identity")
	switch {
	case be.NeverInitialised():
		fmt.Fprintln(env.Stdout, "backups are not set up on this server yet: `ctrlz backup init` puts the new keys in the first secrets set")
	default:
		// The newest secrets set is what the next restore puts back, so it has to hold these keys and not the old ones.
		if err := be.SecretsNow(ctx); err != nil {
			fmt.Fprintf(env.Stdout, "NOT DONE: the newest secrets set of the backup still holds the old keys, and a restore would put them back. Run `sudo ctrlz backup run wal` until it writes the set: %v\n", err)
			code = ExitPartial
		}
	}
	fmt.Fprintln(env.Stdout, "what a person must do now:")
	for _, t := range []string{
		"every node: stop its agent at once (`sudo systemctl disable --now ctrlz-agent`; DNS keeps serving), so that nobody who holds the old keys can steer it. Then install the host clean and enrol it with a new install command",
		"this panel: revoke every old node, each with a fresh code. They no longer trust this panel, and the policy key can be replaced only once they are revoked",
		"a node's old row holds its DNS address, so it has to be removed before the new host can be approved: follow the replacement order of the node runbook (with two nodes this takes a third host for a while)",
		"every device that installed the private root of this panel (private zone CA): remove it, then install the new one",
		"every device that installed a block page root: remove it, then install the new one from the Options of the Profile. The panel sends no notice about this one, so tell your users",
		"this server: `sudo systemctl restart chrony`, so that NTS presents a certificate of the new node CA",
		"every exit of your locations: the old server stored its id, password or key in clear. Change them on the exit servers, then save the new values on the new nodes, and do not reuse the old ones",
		"the other secrets of the old server are not changed by this command. Its public certificates come first: revoke them on the Certificates page with the reason The key was stolen, before a node enrols. Then the rest, as the list The other secrets of the compromise page says",
	} {
		fmt.Fprintln(env.Stdout, "  - "+t)
	}
	return code, nil
}

// hubShows waits until the hub on this host presents the leaf key with the given SPKI hash.
func hubShows(ctx context.Context, env Env, want []byte) error {
	dial, sleep := env.HubSPKI, env.Sleep
	if dial == nil {
		dial = hostops.LocalHubSPKI
	}
	if sleep == nil {
		sleep = time.Sleep
	}
	var last error
	for try := 0; try < hubShowTries; try++ {
		if try > 0 {
			sleep(hubShowEvery)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		got, err := dial(ctx)
		switch {
		case err != nil:
			last = err
		case bytes.Equal(got, want):
			return nil
		default:
			last = errors.New("it still shows another key")
		}
	}
	return last
}
