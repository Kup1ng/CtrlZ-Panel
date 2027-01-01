package hostcli

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// recreated are the services that read the trust directory at their start (p6-ops 3.3, 4.2 step 2).
func recreated() []string { return []string{"hub", "worker", "admin"} }

func runRoot(ctx context.Context, env Env, args []string) int {
	if len(args) == 0 || args[0] != "install" {
		if len(args) > 0 {
			switch args[0] {
			case "init", "rotate", "keygen", "sign-manifest":
				fmt.Fprintf(env.Stderr, "ctrlz-host root %s: that runs on the offline machine, with `ctrlz-root %s`; this tool only installs\n", args[0], args[0])
				return ExitUsage
			}
		}
		return usage(env)
	}
	fs := flag.NewFlagSet("root install", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var yes bool
	fs.BoolVar(&yes, "yes", false, "")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 1 {
		return usage(env)
	}
	file := fs.Arg(0)
	return guarded(ctx, env, "root install", true, func() int {
		// A run that is not finished holds two releases to the installed root: under one that drops a signer neither verifies, and the run
		// can then not end and not go back, with the apps stopped if it was in its stack step (T407-upgrade-S3).
		if err := env.openUpgrade(); err != nil {
			fmt.Fprintf(env.Stderr, "ctrlz-host root install: %v\n", err)
			return ExitNotReady
		}
		code, err := installRoot(ctx, env, file, yes)
		if err != nil {
			fmt.Fprintf(env.Stderr, "ctrlz-host root install: %v\n", err)
		}
		return code
	})
}

// installRoot is p6-ops 4.2 step 2: judge the rotation from the installed root with VerifyRoot, refuse a lab key in
// production and a root that lacks this host's policy_key or catalog_key, print what comes and goes per grant, ask, write
// roots/<n>.json, catalog-keys.json and then root.json, and recreate hub, worker and admin.
func installRoot(ctx context.Context, env Env, file string, yes bool) (int, error) {
	b, err := trust.ReadEnvelopeFileBytes(file)
	if err != nil {
		return ExitFailed, fmt.Errorf("the rotation file: %w", err)
	}
	// The keys that sign are the private ones, so the grant is judged against the halves derived from them: a *_pub file left
	// stale by a stop between two renames (keys --new catalog) must not decide what a root has to name.
	policyPub, err := hostPublic(env, policyKey)
	if err != nil {
		return ExitFailed, err
	}
	catalogPub, err := hostPublic(env, catalogKey)
	if err != nil {
		return ExitFailed, err
	}
	plan, err := trust.PlanInstall(trust.InstallInput{
		Dir: env.TrustDir, File: b, Now: env.Now(), AllowLab: env.AllowLab, PolicyPub: policyPub, CatalogPub: catalogPub,
	})
	if err != nil {
		return ExitFailed, err
	}
	if plan.Installed {
		fmt.Fprintf(env.Stdout, "root version %d is installed already; repairing the files and restarting the services\n", plan.Next.Version)
	} else {
		fmt.Fprintf(env.Stdout, "root version %d -> %d (expires %s)\n", plan.Old.Version, plan.Next.Version, time.Unix(plan.Next.ExpiresAt, 0).UTC().Format("2006-01-02"))
		trust.WriteDiff(env.Stdout, plan.Diff)
		for _, id := range plan.DroppedOffline {
			fmt.Fprintf(env.Stdout, "WARNING: this root drops the offline catalog key %s: data bundles signed with it, such as those of a release, are refused once it is installed\n", id)
		}
		for _, id := range trust.DroppedSigners(plan.Old, plan.Next) {
			fmt.Fprintln(env.Stdout, trust.DroppedSignerWarning(id))
		}
		if !yes {
			ok, err := confirm(env, "Install this root and restart hub, worker and admin?")
			if err != nil {
				return ExitFailed, err
			}
			if !ok {
				fmt.Fprintln(env.Stdout, "not installed")
				return ExitNoConfirm, nil
			}
		}
	}
	if err := plan.Commit(); err != nil {
		return ExitFailed, fmt.Errorf("writing the trust directory: %w", err)
	}
	fmt.Fprintf(env.Stdout, "root version %d written to %s\n", plan.Next.Version, env.TrustDir)
	if env.Recreate == nil {
		fmt.Fprintf(env.Stdout, "NOT DONE: %s were not restarted (%v); they keep the old root until they are: recreate them with docker compose\n", strings.Join(recreated(), ", "), ErrNotBuilt)
		return ExitPartial, nil
	}
	if err := env.Recreate(ctx, recreated()); err != nil {
		return ExitPartial, fmt.Errorf("the root is installed but the services were not restarted: %w", err)
	}
	fmt.Fprintf(env.Stdout, "restarted %s\n", strings.Join(recreated(), ", "))
	return ExitOK, nil
}

// hostPublic is the public half of the host's online key `name`, derived from the private key file and never read from the
// *_pub file beside it, which a stop between two renames can leave stale.
func hostPublic(env Env, name string) (ed25519.PublicKey, error) {
	raw, err := trust.ReadKeyFile(filepath.Join(env.SecretsDir, name))
	if err != nil {
		return nil, fmt.Errorf("this host's %s: %w (run `ctrlz-host keys` first)", name, err)
	}
	priv, err := trust.ParsePrivate(raw)
	if err != nil {
		return nil, fmt.Errorf("this host's %s is not an Ed25519 key in PEM form", name)
	}
	return trust.PublicOf(priv), nil
}

// confirm asks a yes or no question on the terminal and takes only an explicit yes: an empty line, end of input and any other
// word are no, because the answer starts services.
func confirm(env Env, question string) (bool, error) {
	return confirmFrom(env, bufio.NewReader(io.LimitReader(env.Stdin, 256)), question)
}

// confirmFrom is confirm for a command that asks more than once: the answers come through one reader.
func confirmFrom(env Env, in *bufio.Reader, question string) (bool, error) {
	fmt.Fprintf(env.Stdout, "%s [y/N] ", question)
	line, err := in.ReadString('\n')
	if err != nil && line == "" {
		if err == io.EOF {
			return false, nil
		}
		return false, err
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true, nil
	}
	return false, nil
}
