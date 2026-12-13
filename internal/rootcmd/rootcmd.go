// Package rootcmd is `ctrlz root`: the offline half of the root of trust (p6-ops 4.1, 4.2; p4-nodes 3.3). It runs on the
// owner's machine with no network, where the root keys live, and never on the panel server:
//
//	ctrlz root keygen --out FILE                          one new Ed25519 key (a replacement root key, or catalog_offline)
//	ctrlz root init --out-dir DIR --policy-pub F [--catalog-pub F]...
//	ctrlz root rotate --root root.json --key F --key F [--policy-pub F]... [--catalog-pub F]...
//	                  [--replace-root OLD_ID=NEW_PUB]... --out root-N.json
//	ctrlz root sign-manifest --root root.json --key F [--key F]... --out OUT UNSIGNED
//
// Every command that touches a private key refuses to run where `deploy/compose/.env` or a Docker socket exists, unless
// --i-understand-online is given (p4-nodes 3.3): those are the marks of a panel server. Private keys are written once,
// 0600, never overwritten and never to the terminal. What a command returns is judged by shared/manifest, the code the
// nodes run, before a file is written.
//
// The install on the panel host is another command (`ctrlz-host root install`), because it needs the host's keys and lock.
package rootcmd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// Env is what a run reads from outside, replaced in tests.
type Env struct {
	Stdout, Stderr io.Writer
	Now            func() time.Time
	// Exists reports whether a path is there. The online refusal uses it.
	Exists func(path string) bool
	// Rand is the source of key material; nil is crypto/rand.
	Rand io.Reader
	// AllowLab lets a root with the lab test keys be made: a lab build only.
	AllowLab bool
}

func (e Env) withDefaults() Env {
	if e.Stdout == nil {
		e.Stdout = os.Stdout
	}
	if e.Stderr == nil {
		e.Stderr = os.Stderr
	}
	if e.Now == nil {
		e.Now = appclock.Now
	}
	if e.Exists == nil {
		e.Exists = func(p string) bool { _, err := os.Stat(p); return err == nil }
	}
	if e.Rand == nil {
		e.Rand = rand.Reader
	}
	e.AllowLab = e.AllowLab || trust.Lab
	return e
}

// onlineMarks are what a panel server has and the offline machine does not (p4-nodes 3.3).
func onlineMarks() []string {
	return []string{"deploy/compose/.env", "/var/run/docker.sock", "/run/docker.sock"}
}

// errOnline is the refusal of a machine that looks like the panel server.
var errOnline = errors.New("this machine looks like the panel server (deploy/compose/.env or a Docker socket is here); the root keys belong on an offline machine. Pass --i-understand-online only for a lab")

// Run runs one `ctrlz root` command and returns the exit status: 0 done, 1 failed, 2 wrong use.
func Run(_ context.Context, args []string, env Env) int {
	env = env.withDefaults()
	if len(args) == 0 {
		return usage(env)
	}
	var err error
	switch args[0] {
	case "keygen":
		err = keygen(env, args[1:])
	case "init":
		err = initRoot(env, args[1:])
	case "rotate":
		err = rotate(env, args[1:])
	case "sign-manifest":
		err = signManifest(env, args[1:])
	default:
		return usage(env)
	}
	var u *usageError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &u):
		fmt.Fprintf(env.Stderr, "ctrlz root %s: %s\n", args[0], u.msg)
		return 2
	}
	fmt.Fprintf(env.Stderr, "ctrlz root %s: %v\n", args[0], err)
	return 1
}

type usageError struct{ msg string }

func (u *usageError) Error() string { return u.msg }

func usage(env Env) int {
	fmt.Fprintln(env.Stderr, "usage: ctrlz root keygen --out FILE")
	fmt.Fprintln(env.Stderr, "       ctrlz root init --out-dir DIR --policy-pub FILE [--catalog-pub FILE]...")
	fmt.Fprintln(env.Stderr, "       ctrlz root rotate --root root.json --key FILE --key FILE [--policy-pub FILE]... [--catalog-pub FILE]... [--replace-root OLD_ID=NEW_PUB]... --out root-N.json")
	fmt.Fprintln(env.Stderr, "       ctrlz root sign-manifest --root root.json --key FILE [--key FILE]... --out FILE UNSIGNED")
	return 2
}

// list is a repeatable flag.
type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return &usageError{err.Error()}
	}
	return nil
}

func refuseOnline(env Env, override bool) error {
	if override {
		return nil
	}
	for _, p := range onlineMarks() {
		if env.Exists(p) {
			return errOnline
		}
	}
	return nil
}

// readPriv and readPubs load key files with their sizes capped and their form checked.
func readPriv(path string) (ed25519.PrivateKey, error) {
	b, err := trust.ReadKeyFile(path)
	if err != nil {
		return nil, fmt.Errorf("key file %s: %w", filepath.Base(path), err)
	}
	k, err := trust.ParsePrivate(b)
	if err != nil {
		return nil, fmt.Errorf("key file %s: %w", filepath.Base(path), err)
	}
	return k, nil
}

func readPub(path string) (ed25519.PublicKey, error) {
	b, err := trust.ReadKeyFile(path)
	if err != nil {
		return nil, fmt.Errorf("public key file %s: %w", filepath.Base(path), err)
	}
	k, err := trust.ParsePublic(b)
	if err != nil {
		return nil, fmt.Errorf("public key file %s: %w", filepath.Base(path), err)
	}
	return k, nil
}

func readPubs(paths []string) ([]ed25519.PublicKey, error) {
	var out []ed25519.PublicKey
	for _, p := range paths {
		k, err := readPub(p)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, nil
}

// writeKeyPair writes a private key at path (0600, new) and its public half beside it (path + ".pub", 0644).
func writeKeyPair(path string, priv ed25519.PrivateKey) error {
	pem, err := trust.MarshalPrivate(priv)
	if err != nil {
		return err
	}
	pub, err := trust.MarshalPublic(trust.PublicOf(priv))
	if err != nil {
		return err
	}
	if err := trust.WriteNew(path, pem, 0o600); err != nil {
		return fmt.Errorf("writing %s: %w", filepath.Base(path), err)
	}
	if err := trust.WriteNew(path+".pub", pub, 0o644); err != nil {
		return fmt.Errorf("writing %s.pub: %w", filepath.Base(path), err)
	}
	return nil
}

func keygen(env Env, args []string) error {
	fs := newFlags("keygen")
	var out string
	var online bool
	fs.StringVar(&out, "out", "", "")
	fs.BoolVar(&online, "i-understand-online", false, "")
	if err := parse(fs, args); err != nil {
		return err
	}
	if out == "" || fs.NArg() != 0 {
		return &usageError{"--out FILE is required"}
	}
	if err := refuseOnline(env, online); err != nil {
		return err
	}
	_, priv, err := ed25519.GenerateKey(env.Rand)
	if err != nil {
		return err
	}
	if err := writeKeyPair(out, priv); err != nil {
		return err
	}
	fmt.Fprintf(env.Stdout, "key %s written (mode 0600), public half in %s.pub\n", trust.KeyIDHex(trust.PublicOf(priv)), filepath.Base(out))
	return nil
}

func initRoot(env Env, args []string) error {
	fs := newFlags("init")
	var dir string
	var policy, catalog list
	var online bool
	fs.StringVar(&dir, "out-dir", "", "")
	fs.Var(&policy, "policy-pub", "")
	fs.Var(&catalog, "catalog-pub", "")
	fs.BoolVar(&online, "i-understand-online", false, "")
	if err := parse(fs, args); err != nil {
		return err
	}
	if dir == "" || len(policy) == 0 || fs.NArg() != 0 {
		return &usageError{"--out-dir DIR and at least one --policy-pub FILE are required"}
	}
	if err := refuseOnline(env, online); err != nil {
		return err
	}
	policyPubs, err := readPubs(policy)
	if err != nil {
		return err
	}
	catalogPubs, err := readPubs(catalog)
	if err != nil {
		return err
	}
	privs := make([]ed25519.PrivateKey, 3)
	var rootPubs []ed25519.PublicKey
	for i := range privs {
		_, privs[i], err = ed25519.GenerateKey(env.Rand)
		if err != nil {
			return err
		}
		rootPubs = append(rootPubs, trust.PublicOf(privs[i]))
	}
	root, err := trust.NewRoot(trust.InitInput{Now: env.Now(), RootPubs: rootPubs, PolicyPubs: policyPubs, CatalogPubs: catalogPubs, AllowLab: env.AllowLab})
	if err != nil {
		return err
	}
	rootJSON, err := trust.EncodeRoot(root)
	if err != nil {
		return err
	}
	// Nothing is written before the root is built and judged, so a refusal leaves the directory as it was. The keys go first
	// and root.json last: a run that stops in between leaves keys and no root, which is safe, and the next run needs a new directory.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for i, k := range privs {
		if err := writeKeyPair(filepath.Join(dir, fmt.Sprintf("root-%d.key", i+1)), k); err != nil {
			return err
		}
	}
	if err := trust.WriteNew(filepath.Join(dir, trust.RootFile), rootJSON, 0o644); err != nil {
		return err
	}
	sum := sha256.Sum256(rootJSON)
	fmt.Fprintf(env.Stdout, "root version 1 written to %s\n", filepath.Join(dir, trust.RootFile))
	fmt.Fprintf(env.Stdout, "root.json sha256 %s\n", hex.EncodeToString(sum[:]))
	for i, k := range rootPubs {
		fmt.Fprintf(env.Stdout, "root key %d: %s (file root-%d.key, mode 0600)\n", i+1, trust.KeyIDHex(k), i+1)
	}
	fmt.Fprintln(env.Stdout, "keep the root key files on offline media, two of them apart from the third; only root.json goes to the panel")
	return nil
}

func rotate(env Env, args []string) error {
	fs := newFlags("rotate")
	var rootPath, out string
	var keys, policy, catalog, replace list
	var online bool
	fs.StringVar(&rootPath, "root", "", "")
	fs.StringVar(&out, "out", "", "")
	fs.Var(&keys, "key", "")
	fs.Var(&policy, "policy-pub", "")
	fs.Var(&catalog, "catalog-pub", "")
	fs.Var(&replace, "replace-root", "")
	fs.BoolVar(&online, "i-understand-online", false, "")
	if err := parse(fs, args); err != nil {
		return err
	}
	if rootPath == "" || out == "" || len(keys) == 0 || fs.NArg() != 0 {
		return &usageError{"--root FILE, --out FILE and at least one --key FILE are required"}
	}
	if err := refuseOnline(env, online); err != nil {
		return err
	}
	old, err := trust.ReadRootFile(rootPath)
	if err != nil {
		return fmt.Errorf("root file: %w", err)
	}
	in := trust.RotateInput{Old: old, Now: env.Now(), AllowLab: env.AllowLab}
	for _, p := range keys {
		k, err := readPriv(p)
		if err != nil {
			return err
		}
		in.Signers = append(in.Signers, k)
	}
	if in.PolicyPubs, err = readPubs(policy); err != nil {
		return err
	}
	if in.CatalogPubs, err = readPubs(catalog); err != nil {
		return err
	}
	for _, r := range replace {
		id, path, ok := strings.Cut(r, "=")
		if !ok || id == "" || path == "" {
			return &usageError{"--replace-root wants OLD_ID=NEW_PUB_FILE"}
		}
		pub, err := readPub(path)
		if err != nil {
			return err
		}
		in.Replace = append(in.Replace, trust.Replacement{OldID: id, New: pub})
	}
	rot, err := trust.Rotate(in)
	if err != nil {
		return err
	}
	b, err := trust.EncodeEnvelope(rot.Envelope)
	if err != nil {
		return err
	}
	if err := trust.WriteNew(out, b, 0o644); err != nil {
		return fmt.Errorf("writing %s: %w", filepath.Base(out), err)
	}
	fmt.Fprintf(env.Stdout, "root version %d written to %s\n", rot.Root.Version, out)
	trust.WriteDiff(env.Stdout, rot.Diff)
	fmt.Fprintln(env.Stdout, "install it on the panel host with: sudo ctrlz-host root install FILE (the file goes to the host, no key does)")
	return nil
}

func signManifest(env Env, args []string) error {
	fs := newFlags("sign-manifest")
	var rootPath, out string
	var keys list
	var online bool
	fs.StringVar(&rootPath, "root", "", "")
	fs.StringVar(&out, "out", "", "")
	fs.Var(&keys, "key", "")
	fs.BoolVar(&online, "i-understand-online", false, "")
	if err := parse(fs, args); err != nil {
		return err
	}
	if rootPath == "" || out == "" || len(keys) == 0 || fs.NArg() != 1 {
		return &usageError{"--root FILE, --out FILE, at least one --key FILE and the unsigned manifest are required"}
	}
	if err := refuseOnline(env, online); err != nil {
		return err
	}
	root, err := trust.ReadRootFile(rootPath)
	if err != nil {
		return fmt.Errorf("root file: %w", err)
	}
	unsigned, err := trust.ReadEnvelopeFile(fs.Arg(0))
	if err != nil {
		return fmt.Errorf("unsigned manifest: %w", err)
	}
	var signers []ed25519.PrivateKey
	for _, p := range keys {
		k, err := readPriv(p)
		if err != nil {
			return err
		}
		signers = append(signers, k)
	}
	if err := trust.SignManifest(unsigned, signers, root, env.Now()); err != nil {
		return err
	}
	b, err := trust.EncodeEnvelope(unsigned)
	if err != nil {
		return err
	}
	if err := trust.WriteNew(out, b, 0o644); err != nil {
		return fmt.Errorf("writing %s: %w", filepath.Base(out), err)
	}
	fmt.Fprintf(env.Stdout, "signed manifest written to %s (%d signatures, verified against the root)\n", out, len(unsigned.Signatures))
	return nil
}
