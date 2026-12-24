package hostcli

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// `ctrlz rotate policy` (p7-admin-ops 10.6): the rotation of the key that signs heads and pair tables, in the two steps its safety
// needs and with the offline root between them.
//
//  1. `rotate policy` makes a new key beside the old one (policy_key.next) and prints its public half. Nothing is signed with it.
//     The owner makes a root offline that names both keys (`ctrlz root rotate --policy-pub OLD --policy-pub NEW`) and installs it
//     (`ctrlz root install`, which refuses a root that lacks the key the hub signs with now, so the old key cannot be dropped here).
//  2. `rotate policy --cutover` runs when every node that is not revoked reports a root that names the new key. It moves the new
//     key into place, keeps the old one aside and recreates the hub. The next root, made the same way with the new key alone,
//     drops the old key.
//
// The cutover is a command and not something the hub does by itself, because "every node holds the root" is a fact of the
// database (the root version each node reported) and the hub's signing key is a file it reads once at its start: the one place that
// can read both and restart the hub is this tool, which already restarts the hub for `root install`.

// The pending key beside the live one. The names follow the other keys of the directory (`policy_key`, `policy_key_pub`), and
// ensureKey adds the "_pub" half.
const nextPolicyKey = policyKey + ".next"

func rotateUsage(env Env) int {
	fmt.Fprintln(env.Stderr, "usage: ctrlz-host rotate policy [--out DIR]            make the new policy key and show its public half")
	fmt.Fprintln(env.Stderr, "       ctrlz-host rotate policy --status                what is pending, and which nodes still lack the root that names it")
	fmt.Fprintln(env.Stderr, "       ctrlz-host rotate policy --cutover [--yes]       sign with the new key (every node must hold the root that names it)")
	fmt.Fprintln(env.Stderr, "       ctrlz-host rotate backup-sign                    a new catalog key, introduced by a key line the old key signs (P7 9.4)")
	fmt.Fprintln(env.Stderr, "       ctrlz-host rotate hub-identity [--yes]           new hub TLS key, node CA, zone CA and block page root key; every node enrols again")
	return ExitUsage
}

func runRotate(ctx context.Context, env Env, args []string) int {
	if len(args) == 1 && args[0] == "backup-sign" {
		return runRotateBackupSign(ctx, env)
	}
	if len(args) > 0 && args[0] == "hub-identity" {
		return runRotateHubIdentity(ctx, env, args[1:])
	}
	if len(args) == 0 || args[0] != "policy" {
		return rotateUsage(env)
	}
	fs := flag.NewFlagSet("rotate policy", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var out string
	var status, cutover, yes bool
	fs.StringVar(&out, "out", "", "")
	fs.BoolVar(&status, "status", false, "")
	fs.BoolVar(&cutover, "cutover", false, "")
	fs.BoolVar(&yes, "yes", false, "")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || status && cutover || (status || cutover) && out != "" || yes && !cutover {
		return rotateUsage(env)
	}
	switch {
	case status:
		// Reads only, and takes no lock, as `install --check` does: it is how an operator waits for the nodes.
		code, err := policyStatus(ctx, env)
		if err != nil {
			fmt.Fprintf(env.Stderr, "ctrlz-host rotate policy: %v\n", err)
		}
		return code
	case cutover:
		return guarded(ctx, env, "rotate policy", true, func() int {
			code, err := policyCutover(ctx, env, yes)
			if err != nil {
				fmt.Fprintf(env.Stderr, "ctrlz-host rotate policy: %v\n", err)
			}
			return code
		})
	}
	// A restore in progress brings the old keys (P7 9.6): a key made now would be one no root names and no backup holds.
	return guarded(ctx, env, "rotate policy", true, func() int {
		if err := policyBegin(env, out); err != nil {
			fmt.Fprintf(env.Stderr, "ctrlz-host rotate policy: %v\n", err)
			return ExitFailed
		}
		return ExitOK
	})
}

// pendingPolicy is the rotation on disk: the live key and the one beside it (nil when none). liveRaw and nextRaw are the private
// keys in PEM form, so they are secret.Bytes: no verb over this struct, or over one that holds it, can print them.
type pendingPolicy struct {
	live, next       ed25519.PublicKey
	liveRaw, nextRaw secret.Bytes
}

// wipe zeroes both private keys. Every caller of readPolicy defers it, the error of the read included: the live key may already be
// held when the pending one does not read.
func (p pendingPolicy) wipe() {
	p.liveRaw.Wipe()
	p.nextRaw.Wipe()
}

// halfDone says the key that is live is the pending one already: a cutover that stopped after it moved the file and before the hub
// was restarted. Running the cutover again finishes it.
func (p pendingPolicy) halfDone() bool { return p.next != nil && p.live.Equal(p.next) }

func readPolicy(env Env) (pendingPolicy, error) {
	var p pendingPolicy
	raw, err := trust.ReadKeyFile(filepath.Join(env.SecretsDir, policyKey))
	if err != nil {
		return p, fmt.Errorf("this host's %s: %w (run `ctrlz-host keys` first)", policyKey, err)
	}
	priv, err := trust.ParsePrivate(raw)
	if err != nil {
		clear(raw)
		return p, fmt.Errorf("this host's %s is not an Ed25519 key in PEM form", policyKey)
	}
	// Only the public half and the file's bytes are needed from here, so the parsed key goes at once.
	p.live, p.liveRaw = trust.PublicOf(priv), secret.TakeBytes(raw)
	clear(priv)
	raw, err = trust.ReadKeyFile(filepath.Join(env.SecretsDir, nextPolicyKey))
	switch {
	case errors.Is(err, os.ErrNotExist):
		return p, nil
	case err != nil:
		return p, fmt.Errorf("reading %s: %w", nextPolicyKey, err)
	}
	if priv, err = trust.ParsePrivate(raw); err != nil {
		clear(raw)
		return p, fmt.Errorf("%s is not an Ed25519 key in PEM form; move it away and run this again", nextPolicyKey)
	}
	p.next, p.nextRaw = trust.PublicOf(priv), secret.TakeBytes(raw)
	clear(priv)
	return p, nil
}

// policyBegin is step 1: make policy_key.next when it is not there, and show its public half. A second run shows the same key.
func policyBegin(env Env, outDir string) error {
	if err := secureSecretsDir(env.SecretsDir); err != nil {
		return err
	}
	p, err := readPolicy(env)
	defer p.wipe()
	if err != nil {
		return err
	}
	if p.halfDone() {
		return errors.New("a cutover stopped half way (the live policy_key is the pending one): run `ctrlz-host rotate policy --cutover` again to finish it")
	}
	pub, made, err := ensureKey(env, nextPolicyKey)
	if err != nil {
		return err
	}
	pem, err := trust.MarshalPublic(pub)
	if err != nil {
		return err
	}
	if outDir != "" {
		if err := os.MkdirAll(outDir, 0o755); err != nil {
			return err
		}
		if err := trust.Replace(filepath.Join(outDir, "policy_key_next_pub"), pem, 0o644); err != nil {
			return err
		}
	}
	verb := "kept the pending"
	if made {
		verb = "made a new"
	}
	fmt.Fprintf(env.Stdout, "%s policy key: key id %s (the key in use is %s and keeps signing)\n", verb, trust.KeyIDHex(pub), trust.KeyIDHex(p.live))
	fmt.Fprintf(env.Stdout, "its public half (for --policy-pub):\n%s", pem)
	if outDir != "" {
		fmt.Fprintf(env.Stdout, "also written to %s\n", filepath.Join(outDir, "policy_key_next_pub"))
	}
	fmt.Fprintln(env.Stdout, "next: on the offline machine make a root that names the old key and the new one")
	fmt.Fprintln(env.Stdout, "      (ctrlz root rotate --policy-pub policy_key_pub --policy-pub policy_key_next_pub ...), install it with `ctrlz-host root install`,")
	fmt.Fprintln(env.Stdout, "      wait until the nodes hold it (`ctrlz-host rotate policy --status`), then run `ctrlz-host rotate policy --cutover`")
	return nil
}

// nodeRoots reads the root version each node reported, by `ctrlz-admin trust --json` in the admin container: the host tool has no
// database connection of its own (as for `bundles`, install step 6).
func nodeRoots(ctx context.Context, env Env) ([]trust.NodeRoot, error) {
	if env.NodeRoots != nil {
		return env.NodeRoots(ctx)
	}
	out, err := opsEnv(env).Compose.Do(ctx, "admin", "trust", "--json")
	if err != nil {
		return nil, fmt.Errorf("the root versions of the nodes were not read: %w", err)
	}
	return parseNodeRoots(out)
}

// parseNodeRoots reads what `ctrlz-admin trust --json` prints. A list with no node is `[]`; `null` or anything that is not a list is
// no answer, so a failed read can never look like a panel with no node (which would let the cutover through).
func parseNodeRoots(out []byte) ([]trust.NodeRoot, error) {
	// Four nodes exist (D25); a megabyte is a thousand times what the answer is.
	if len(out) > 1<<20 {
		return nil, errors.New("ctrlz-admin trust answered with more than a node list can be")
	}
	var rows []trust.NodeRoot
	if err := json.Unmarshal(out, &rows); err != nil || rows == nil {
		return nil, errors.New("ctrlz-admin trust did not answer in JSON")
	}
	return rows, nil
}

// readiness is what both --status and --cutover judge: which root first names the pending key, and who is behind it.
type readiness struct {
	since  uint64
	behind []trust.NodeRoot
	nodes  int
}

// judge returns an error text for a rotation that cannot go on (the installed root does not name the key); an error here never
// means "the nodes are behind", which is a result.
func judge(ctx context.Context, env Env, p pendingPolicy) (readiness, error) {
	var r readiness
	var err error
	if r.since, err = trust.PolicyNamedSince(env.TrustDir, p.next); err != nil {
		if errors.Is(err, trust.ErrPolicyNotNamed) {
			pem, _ := trust.MarshalPublic(p.next)
			return r, fmt.Errorf("the installed root does not name the pending key %s: install a root that names it first (public half:\n%s)", trust.KeyIDHex(p.next), pem)
		}
		return r, fmt.Errorf("the installed root: %w", err)
	}
	rows, err := nodeRoots(ctx, env)
	if err != nil {
		return r, err
	}
	r.nodes, r.behind = len(rows), trust.NodesBehind(rows, r.since)
	return r, nil
}

func printBehind(env Env, r readiness) {
	fmt.Fprintf(env.Stdout, "root version %d is the first that names the new key; %d of %d nodes still lack it (revoked nodes do not count):\n", r.since, len(r.behind), r.nodes)
	for _, n := range r.behind {
		have := "no root version reported"
		if n.RootVersion != nil {
			have = fmt.Sprintf("reports root version %d", *n.RootVersion)
		}
		// %q: a node's name is text an admin typed, and the terminal is not the place for its control characters.
		fmt.Fprintf(env.Stdout, "  node %q (%s): %s\n", n.Name, n.Status, have)
	}
}

func policyStatus(ctx context.Context, env Env) (int, error) {
	p, err := readPolicy(env)
	defer p.wipe()
	if err != nil {
		return ExitFailed, err
	}
	if p.next == nil {
		// A rotation ends with the root that names the live key alone: until it is installed every node still accepts heads signed
		// by the retired key, so "nothing pending" must not hide it (10.6 step 3).
		old, err := trust.PolicyKeysOtherThan(env.TrustDir, p.live)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return ExitFailed, fmt.Errorf("the installed root: %w", err)
		}
		if len(old) > 0 {
			fmt.Fprintf(env.Stdout, "no key is pending, but the installed root still trusts retired policy key %s: install the following root that names only %s\n", strings.Join(old, ", "), trust.KeyIDHex(p.live))
			return ExitNotReady, nil
		}
		fmt.Fprintf(env.Stdout, "no rotation is pending; the policy key in use is %s\n", trust.KeyIDHex(p.live))
		return ExitOK, nil
	}
	if p.halfDone() {
		fmt.Fprintf(env.Stdout, "a cutover stopped half way: the live policy_key is the pending key %s; run `rotate policy --cutover` again to restart the hub\n", trust.KeyIDHex(p.live))
		return ExitNotReady, nil
	}
	fmt.Fprintf(env.Stdout, "pending key %s; the key in use is %s\n", trust.KeyIDHex(p.next), trust.KeyIDHex(p.live))
	r, err := judge(ctx, env, p)
	if err != nil {
		return ExitNotReady, err
	}
	if len(r.behind) > 0 {
		printBehind(env, r)
		return ExitNotReady, nil
	}
	fmt.Fprintf(env.Stdout, "every node that is not revoked holds root version %d or later: `rotate policy --cutover` may run\n", r.since)
	return ExitOK, nil
}

// policyCutover is step 2. Every write is safe to repeat and the order is: the old key kept aside, the live file replaced, the hub
// restarted, and only then the pending files removed, so a run that stops anywhere is finished by running it again (the live key
// equal to the pending one is the mark of a half-done run).
func policyCutover(ctx context.Context, env Env, yes bool) (int, error) {
	p, err := readPolicy(env)
	defer p.wipe()
	if err != nil {
		return ExitFailed, err
	}
	if p.next == nil {
		return ExitFailed, errors.New("no rotation is pending: run `ctrlz-host rotate policy` first")
	}
	// A half-done run has replaced policy_key already: any hub restart loads the new key whatever the nodes hold, so the node gate
	// protects nobody and would only block the run that finishes it (and say "nothing was changed" when something was).
	var r readiness
	if !p.halfDone() {
		if r, err = judge(ctx, env, p); err != nil {
			return ExitFailed, err
		}
	}
	if len(r.behind) > 0 {
		// Signing now would make these nodes refuse every head until they are enrolled again, so nothing is changed.
		printBehind(env, r)
		fmt.Fprintln(env.Stdout, "nothing was changed; run this again when they hold it (a node that will not come back is revoked first)")
		return ExitNotReady, nil
	}
	pubPEM, err := trust.MarshalPublic(p.next)
	if err != nil {
		return ExitFailed, err
	}
	if !p.halfDone() {
		fmt.Fprintf(env.Stdout, "the hub will sign with %s instead of %s; every node that is not revoked holds root version %d or later\n", trust.KeyIDHex(p.next), trust.KeyIDHex(p.live), r.since)
		if !yes {
			ok, err := confirm(env, "Sign with the new policy key and restart the hub?")
			if err != nil {
				return ExitFailed, err
			}
			if !ok {
				fmt.Fprintln(env.Stdout, "not changed")
				return ExitNoConfirm, nil
			}
		}
		// The chained log first, and nothing changes when it cannot be written (rule console-state-change-is-audited, P7B6-r1-6): the key
		// every node trusts is replaced only with a row that says so. A half-done run was noted by the run it finishes.
		d := env.backupDeps()
		rec := backup.AdminRecorder{Run: d.Run, Pending: filepath.Join(d.Paths.Ops, "pending")}
		if err := rec.NoteErr(ctx, "key.policy_rotated", nil); err != nil {
			return ExitFailed, errors.New("the audit note was not written, so nothing was changed (is the admin container up?)")
		}
		oldID := trust.KeyIDHex(p.live)
		oldCopy := filepath.Join(env.SecretsDir, policyKey+"."+oldID+".old")
		// The same name is the same key (the id is derived from it), so a copy an earlier run left is the one to keep.
		if err := trust.WriteNew(oldCopy, p.liveRaw.Reveal(), 0o400); err != nil && !errors.Is(err, os.ErrExist) {
			return ExitFailed, fmt.Errorf("keeping the old key: %w", err)
		}
		if err := trust.Replace(filepath.Join(env.SecretsDir, policyKey), p.nextRaw.Reveal(), 0o444); err != nil {
			return ExitFailed, fmt.Errorf("writing %s: %w", policyKey, err)
		}
		fmt.Fprintf(env.Stdout, "policy_key is now %s; the old key is kept as %s\n", trust.KeyIDHex(p.next), filepath.Base(oldCopy))
	} else {
		fmt.Fprintln(env.Stdout, "the live policy_key is the new key already; restarting the hub")
	}
	// The public half is written on every run, the half-done one included: a stop between the two renames leaves policy_key new and
	// policy_key_pub old, and nothing else would ever repair it (ensureKey refuses the pair from then on).
	if err := trust.Replace(filepath.Join(env.SecretsDir, policyKey+"_pub"), pubPEM, 0o444); err != nil {
		return ExitFailed, fmt.Errorf("writing %s_pub: %w", policyKey, err)
	}
	// Only the hub holds policy_key (the compose file mounts it nowhere else).
	if env.Recreate == nil {
		fmt.Fprintf(env.Stdout, "NOT DONE: the hub was not restarted (%v); it signs with the old key until it is: recreate it with docker compose, then run this again\n", ErrNotBuilt)
		return ExitPartial, nil
	}
	if err := env.Recreate(ctx, []string{"hub"}); err != nil {
		return ExitPartial, fmt.Errorf("the key is in place but the hub was not restarted (run this again): %w", err)
	}
	// The public half goes first and the private file last: policy_key.next is what marks a cutover as half done (the live key equals
	// it), so a stop between the two removals is finished by running this again, and never leaves a lone policy_key.next_pub that
	// would make the next rotation's ensureKey refuse a new key.
	for _, n := range []string{nextPolicyKey + "_pub", nextPolicyKey} {
		if err := os.Remove(filepath.Join(env.SecretsDir, n)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return ExitPartial, fmt.Errorf("removing %s: %w", n, err)
		}
	}
	fmt.Fprintln(env.Stdout, "restarted hub; it signs with the new key")
	// The offline machine holds the public files it was given earlier, so the new key's own is printed here: the policy_key_pub of an
	// out directory made by `keys --out` before the cutover is still the old key.
	fmt.Fprintf(env.Stdout, "the new policy key is %s; its public half (the policy_key_next_pub of step 1):\n%s", trust.KeyIDHex(p.next), pubPEM)
	fmt.Fprintf(env.Stdout, "next: make the following root with the new key alone (ctrlz root rotate --policy-pub policy_key_next_pub ..., the file of step 1 or the PEM above) and install it; the nodes drop the old key with it.\n")
	// A run that finishes a half-done one does not know the old id (the live key is the new one already), so the files name it.
	olds, _ := filepath.Glob(filepath.Join(env.SecretsDir, policyKey+".*.old"))
	for _, o := range olds {
		fmt.Fprintf(env.Stdout, "      Delete the old private key %s once that root is installed.\n", filepath.Base(o))
	}
	return ExitOK, nil
}

// runRotateBackupSign is the command of P7 9.4. It runs under the host's lock like every other write to the repository and the keys, and
// refuses while a restore is open for the same reason rotate policy does: the chain a restore reads is the one it was given.
func runRotateBackupSign(ctx context.Context, env Env) int {
	return guarded(ctx, env, "rotate backup-sign", true, func() int {
		be, _ := env.backupEnv("rotate backup-sign")
		res, err := be.RotateSign(ctx)
		if err != nil {
			fmt.Fprintf(env.Stderr, "ctrlz-host rotate backup-sign: %v\n", err)
			return ExitFailed
		}
		fmt.Fprintln(env.Stdout, "keep every line below in your offline verify.pub, oldest first:")
		fmt.Fprint(env.Stdout, res.VerifyPub)
		if res.Resumed {
			fmt.Fprintln(env.Stderr, "ctrlz-host rotate backup-sign: finished a rotation that an earlier run left half done")
		}
		if res.SecretsErr != nil {
			fmt.Fprintf(env.Stderr, "ctrlz-host rotate backup-sign: the key is rotated, but the secrets set was not written (the timer will retry): %v\n", res.SecretsErr)
		}
		return ExitOK
	})
}
