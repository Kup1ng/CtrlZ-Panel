// Package rootcmd is the offline half of the root of trust (p6-ops 4.1, 4.2; p4-nodes 3.3). It runs on the owner's
// machine with no network, where the root keys live, and never on the panel server. It has two entry points that differ in
// the name alone: cmd/ctrlz-root, the program of the release set that the owner carries to that machine, and `ctrlz root`
// of the main binary:
//
//	ctrlz root keygen --out FILE                          one new Ed25519 key (a replacement root key, or catalog_offline)
//	ctrlz root init --out-dir DIR --policy-pub F [--catalog-pub F]...
//	ctrlz root rotate --root root.json [--root-hash H] [--chain root-N.json]... --key F --key F [--policy-pub F]...
//	                  [--catalog-pub F]... [--replace-root OLD_ID=NEW_PUB]... --out root-N.json
//	ctrlz root sign-manifest --root root.json [--root-hash H] [--chain root-N.json]... --kind K --key F [--key F]...
//	                  --out OUT UNSIGNED
//
// --root is always the version 1 root.json that `init` wrote on this machine, and each later rotation that was installed
// is a --chain envelope, oldest first (trust.CurrentRoot says why). The shape of a first root proves nothing about where
// the file came from, so both commands print the SHA-256 of --root, which `init` printed and the owner wrote down, and
// --root-hash refuses another file. `rotate` also writes the new root as a plain file beside its envelope,
// `root-N.root.json`, which is what `pack` and `build panel` take on the build machine.
//
// Every command that touches a private key refuses to run on a machine that has the marks of a panel server, unless
// --i-understand-online is given (p4-nodes 3.3). Private keys are written once, 0600 where the file system keeps a mode,
// never overwritten and never to the terminal. What a command returns is judged by shared/manifest, the code the nodes run,
// before a file is written.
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
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"google.golang.org/protobuf/proto"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// Env is what a run reads from outside, replaced in tests.
type Env struct {
	// Prog is how the operator starts the command, for the messages: cmd/ctrlz-root sets its own name; empty is
	// `ctrlz root`, the subcommand of the main binary.
	Prog           string
	Stdout, Stderr io.Writer
	Now            func() time.Time
	// Stat says what is known of a path: nil when it is there, an error that is fs.ErrNotExist when it is not, and another
	// error when it cannot be looked at. The online refusal uses it.
	Stat func(path string) error
	// Rand is the source of key material; nil is crypto/rand.
	Rand io.Reader
	// AllowLab lets a root with the lab test keys be made: a lab build only.
	AllowLab bool
}

func (e Env) withDefaults() Env {
	if e.Prog == "" {
		e.Prog = "ctrlz root"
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
	if e.Stat == nil {
		e.Stat = statPath
	}
	if e.Rand == nil {
		e.Rand = rand.Reader
	}
	e.AllowLab = e.AllowLab || trust.Lab
	return e
}

func statPath(p string) error {
	_, err := os.Stat(p)
	return err
}

// mark is one path of a panel server.
type mark struct {
	path string
	// closedIsAbsent lets a path that the user may not look at pass. Any other unreadable mark is a reason to refuse, not
	// to go on: a folder that another user owns can hide what is looked for.
	closedIsAbsent bool
}

// onlineMarks are what a panel server has and the offline machine does not (p4-nodes 3.3). A server installed from a
// release has no deploy/compose/.env, and at the first install it has no Docker yet; it has /srv/ctrlz from the `keys`
// step, which is just when the root is made, and /etc/ctrlz/trust and /opt/ctrlz from the install. Not /etc/ctrlz alone:
// the Linux client script keeps its own configuration there, in a folder only root may look into, so that for an ordinary
// user of such a machine /etc/ctrlz/trust cannot be looked at. A server is still caught there by /srv/ctrlz and
// /opt/ctrlz, which everyone can see.
func onlineMarks() []mark {
	return []mark{{path: "deploy/compose/.env"}, {path: "/var/run/docker.sock"}, {path: "/run/docker.sock"}, {path: "/srv/ctrlz"}, {path: "/etc/ctrlz/trust", closedIsAbsent: true}, {path: "/opt/ctrlz"}}
}

// lookFor is the refusal for the first mark that is there or may be. It names the path and which of the two it was, so that
// an owner whose own machine is refused can see why, and need not switch every mark off to go on.
func lookFor(stat func(string) error, marks []mark) error {
	for _, m := range marks {
		err := stat(m.path)
		found := "is here"
		switch {
		case errors.Is(err, fs.ErrNotExist), m.closedIsAbsent && errors.Is(err, fs.ErrPermission):
			continue
		case err != nil:
			found = "cannot be looked at"
		}
		return fmt.Errorf("this machine looks like the panel server: %s %s; the root keys belong on an offline machine. Pass --i-understand-online only for a lab", m.path, found)
	}
	return nil
}

// Run runs one command of the root of trust and returns the exit status: 0 done, 1 failed, 2 wrong use.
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
		fmt.Fprintf(env.Stderr, "%s %s: %s\n", env.Prog, args[0], u.msg)
		return 2
	}
	fmt.Fprintf(env.Stderr, "%s %s: %v\n", env.Prog, args[0], err)
	return 1
}

type usageError struct{ msg string }

func (u *usageError) Error() string { return u.msg }

func usage(env Env) int {
	fmt.Fprintln(env.Stderr, "usage: "+env.Prog+" keygen --out FILE")
	fmt.Fprintln(env.Stderr, "       "+env.Prog+" init --out-dir DIR --policy-pub FILE [--catalog-pub FILE]...")
	fmt.Fprintln(env.Stderr, "       "+env.Prog+" rotate --root root.json [--root-hash SHA256] [--chain root-N.json]... --key FILE --key FILE [--policy-pub FILE]... [--catalog-pub FILE]... [--replace-root OLD_ID=NEW_PUB]... --out root-N.json")
	fmt.Fprintln(env.Stderr, "       "+env.Prog+" sign-manifest --root root.json [--root-hash SHA256] [--chain root-N.json]... --kind KIND --key FILE [--key FILE]... --out FILE UNSIGNED")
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
	return lookFor(env.Stat, onlineMarks())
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
	// Both names are looked at before either is written. A public half left by an earlier key of this name would otherwise
	// stop the second write only, and leave the new private key beside a public half that is not its own.
	for _, p := range []string{path, path + ".pub"} {
		switch _, err := os.Lstat(p); {
		case err == nil:
			return fmt.Errorf("%s exists already: nothing is written, give a new name or delete the old file", filepath.Base(p))
		case !errors.Is(err, fs.ErrNotExist):
			return fmt.Errorf("looking at %s: %w", filepath.Base(p), err)
		}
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
	fmt.Fprintf(env.Stdout, "key %s written (%s), public half in %s.pub\n", trust.KeyIDHex(trust.PublicOf(priv)), keyAccess(out), filepath.Base(out))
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
		file := fmt.Sprintf("root-%d.key", i+1)
		fmt.Fprintf(env.Stdout, "root key %d: %s (file %s, %s)\n", i+1, trust.KeyIDHex(k), file, keyAccess(filepath.Join(dir, file)))
	}
	fmt.Fprintln(env.Stdout, "keep the root key files on offline media, two of them apart from the third, and a copy of root.json with them: every later change starts from it; only root.json goes to the panel")
	return nil
}

func rotate(env Env, args []string) error {
	fs := newFlags("rotate")
	var rootPath, rootHash, out string
	var keys, policy, catalog, replace, chain list
	var online bool
	fs.StringVar(&rootPath, "root", "", "")
	fs.StringVar(&rootHash, "root-hash", "", "")
	fs.Var(&chain, "chain", "")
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
	old, err := currentRoot(env.Stdout, rootPath, rootHash, chain)
	if err != nil {
		return err
	}
	// The whole root that is changed, not only the difference: a difference against a wrong root can say "unchanged".
	describeRoot(env.Stdout, "the root being changed", old)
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
	plain, err := trust.EncodeRoot(rot.Root)
	if err != nil {
		return err
	}
	plainPath := strings.TrimSuffix(out, ".json") + ".root.json"
	if _, err := os.Lstat(plainPath); err == nil {
		return fmt.Errorf("%s exists already: give --out a new name", filepath.Base(plainPath))
	}
	if err := trust.WriteNew(out, b, 0o644); err != nil {
		return fmt.Errorf("writing %s: %w", filepath.Base(out), err)
	}
	if err := trust.WriteNew(plainPath, plain, 0o644); err != nil {
		return fmt.Errorf("writing %s: %w", filepath.Base(plainPath), err)
	}
	fmt.Fprintf(env.Stdout, "root version %d written to %s\n", rot.Root.Version, out)
	trust.WriteDiff(env.Stdout, rot.Diff)
	warnDroppedCatalog(env.Stdout, old, rot.Root)
	for _, id := range trust.DroppedSigners(old, rot.Root) {
		fmt.Fprintln(env.Stdout, trust.DroppedSignerWarning(id))
	}
	fmt.Fprintf(env.Stdout, "the build machine takes %s as --root (public)\n", plainPath)
	fmt.Fprintf(env.Stdout, "install it on the panel host with: sudo ctrlz root install %s (the file goes to the host, no key does)\n", filepath.Base(out))
	// Only what the server holds is chained: a root that was made and thrown away would give the next one a version the
	// server does not take.
	fmt.Fprintf(env.Stdout, "once the panel host has installed it, keep %s here: every later rotate and sign-manifest gives it with --chain, after the older ones. If you do not install it, delete it and %s, and never chain it\n", filepath.Base(out), filepath.Base(plainPath))
	return nil
}

// currentRoot reads the version 1 root and the rotation envelopes after it (trust.CurrentRoot). It prints the SHA-256 of the
// version 1 file, and with a wantHash it refuses a file of another one.
func currentRoot(w io.Writer, rootPath, wantHash string, chain []string) (*signv1.Root, error) {
	base, sum, err := trust.ReadRootFileSum(rootPath)
	if err != nil {
		return nil, fmt.Errorf("root file: %w", err)
	}
	got := hex.EncodeToString(sum[:])
	fmt.Fprintf(w, "sha256 of %s: %s\n", filepath.Base(rootPath), got)
	// Get-FileHash of Windows writes capitals.
	if wantHash != "" && !strings.EqualFold(strings.TrimSpace(wantHash), got) {
		return nil, fmt.Errorf("%s is not the file --root-hash names: take the root.json that `init` wrote", filepath.Base(rootPath))
	}
	var envs []*signv1.Envelope
	for _, p := range chain {
		e, err := trust.ReadEnvelopeFile(p)
		if err != nil {
			return nil, fmt.Errorf("chain file %s: %w", filepath.Base(p), err)
		}
		envs = append(envs, e)
	}
	return trust.CurrentRoot(base, envs)
}

// describeRoot prints a root with its full key ids, so that the owner can compare them with what `init` printed.
func describeRoot(w io.Writer, what string, r *signv1.Root) {
	fmt.Fprintf(w, "%s: version %d, %d of %d root keys sign, expires %s\n", what, r.Version, r.Threshold, len(r.RootKeyIds), day(r.ExpiresAt))
	for _, id := range r.RootKeyIds {
		fmt.Fprintf(w, "  root     %x\n", id)
	}
	for _, g := range []struct {
		name string
		role signv1.Role
	}{{"policy", signv1.Role_ROLE_POLICY}, {"catalog", signv1.Role_ROLE_CATALOG}} {
		for _, id := range trust.GrantIDs(r, g.role) {
			fmt.Fprintf(w, "  %-8s %s\n", g.name, id)
		}
	}
}

// warnDroppedCatalog names each catalog key that the new root no longer has. `--catalog-pub` is the whole list, so a
// command that names one key drops the offline key too, and no data bundle of a release verifies after that.
func warnDroppedCatalog(w io.Writer, old, next *signv1.Root) {
	kept := trust.GrantIDs(next, signv1.Role_ROLE_CATALOG)
	for _, id := range trust.GrantIDs(old, signv1.Role_ROLE_CATALOG) {
		if !slices.Contains(kept, id) {
			fmt.Fprintf(w, "WARNING: the catalog role drops key %s: data bundles signed with it will not verify against the new root. If it is your catalog_offline key and you did not mean to retire it, do not install this file.\n", id)
		}
	}
}

func day(unix int64) string { return time.Unix(unix, 0).UTC().Format("2006-01-02") }

func signManifest(env Env, args []string) error {
	fs := newFlags("sign-manifest")
	var rootPath, rootHash, out, kind string
	var keys, chain list
	var online bool
	fs.StringVar(&rootPath, "root", "", "")
	fs.StringVar(&rootHash, "root-hash", "", "")
	fs.Var(&chain, "chain", "")
	fs.StringVar(&kind, "kind", "", "")
	fs.StringVar(&out, "out", "", "")
	fs.Var(&keys, "key", "")
	fs.BoolVar(&online, "i-understand-online", false, "")
	if err := parse(fs, args); err != nil {
		return err
	}
	if rootPath == "" || out == "" || kind == "" || len(keys) == 0 || fs.NArg() != 1 {
		return &usageError{"--root FILE, --kind KIND, --out FILE, at least one --key FILE and the unsigned manifest are required"}
	}
	if err := refuseOnline(env, online); err != nil {
		return err
	}
	root, err := currentRoot(env.Stdout, rootPath, rootHash, chain)
	if err != nil {
		return err
	}
	unsigned, sum, err := trust.ReadManifestFileSum(fs.Arg(0))
	if err != nil {
		return fmt.Errorf("unsigned manifest: %w", err)
	}
	// The owner says which kind they are about to sign, and the file must be of that kind: its name says nothing, and
	// whoever can write to the build machine or the media chooses the name.
	got, ok := trust.KindName(unsigned.PayloadType)
	if !ok {
		return errors.New("the file is not a bundle manifest")
	}
	if got != kind {
		return fmt.Errorf("the file is a %s manifest and not a %s manifest: it is not signed", got, kind)
	}
	// The reserved kinds (p6-ops 1.2) are made by no builder, so a signature over one would be of something else.
	if (kind == "certs" || kind == "images") && !env.AllowLab {
		return fmt.Errorf("%s is a reserved kind: no release has it", kind)
	}
	if err := describeManifest(env.Stdout, unsigned, filepath.Base(fs.Arg(0)), sum); err != nil {
		return err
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

// describeManifest prints what is about to be signed, so that the signer can compare it with what the build printed.
func describeManifest(w io.Writer, e *signv1.Envelope, name string, sum [sha256.Size]byte) error {
	m := &signv1.Manifest{}
	if err := proto.Unmarshal(e.Payload, m); err != nil {
		return errors.New("the manifest does not decode")
	}
	var size uint64
	for _, f := range m.Files {
		size += f.Size
	}
	kind, _ := trust.KindName(e.PayloadType)
	// The tag is quoted: it is text of the file, and a terminal acts on control characters.
	fmt.Fprintf(w, "to sign: %s, tag %q, version %d, made %s, expires %s, %d files of %d bytes\n", kind, m.Tag, m.Version, day(m.CreatedAt), day(m.ExpiresAt), len(m.Files), size)
	fmt.Fprintf(w, "sha256 of %s: %s\n", name, hex.EncodeToString(sum[:]))
	return nil
}
