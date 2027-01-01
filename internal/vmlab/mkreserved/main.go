// Command mkreserved makes the files the lab needs and the product tools refuse to make: each is validly signed, so that the
// panel's own refusal is what the lab sees and not a refusal of a bad signature.
//
//	mkreserved --kind certs|images --root root.json --key FILE [--key FILE]... --out FILE
//	mkreserved --expire DIR        --root root.json --key FILE [--key FILE]... --out FILE
//	mkreserved --keyid PUBFILE     --out FILE
//
// The third writes the key id of a public key file, which the judge of firstcat compares with what `bundle verify` names. The
// first makes a bundle of a reserved kind for the import step (p6-ops 11.6; code kind_refused, p6-ops 1.2). The second
// takes a services bundle directory that `build dir` wrote and signs it with dates that have run out, for the scenario
// firstcat (code not_fresh).
//
// It lives in the lab harness and never in `ctrlz-release`: the product builder refuses both reserved kinds on purpose
// (internal/release Params.check: "a file nobody can import is no build") and packs no file that is not fresh, so a product
// tool that could make either would contradict that rule. Nothing here is built into a release image;
// scripts/vmlab/lab-release.sh builds it with the other lab tools and runs it once the lab root exists.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

func main() { os.Exit(run(os.Args[1:], os.Stderr, appclock.Now())) }

// payloadName is the one file the bundle carries. The importer refuses the kind before it reads a file, so the content only
// has to make a manifest that passes manifest.CheckManifest.
const payloadName = "reserved.txt"

// payload says in words what the file is, in case someone opens it.
const payload = "ctrlz lab: a bundle of a reserved kind, made to be refused on import (p6-ops 1.2).\n"

// lifetime is the validity of the lab's file. The lab runs for hours, so a day would do; a week keeps a rerun of the same
// release from failing on a clock.
const lifetime = 7 * 24 * time.Hour

type keyList []string

func (k *keyList) String() string     { return "" }
func (k *keyList) Set(v string) error { *k = append(*k, v); return nil }

func run(args []string, errw io.Writer, now time.Time) int {
	flags := flag.NewFlagSet("mkreserved", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var kind, expire, keyid, rootPath, out string
	var keys keyList
	flags.StringVar(&kind, "kind", "", "")
	flags.StringVar(&expire, "expire", "", "")
	flags.StringVar(&keyid, "keyid", "", "")
	flags.StringVar(&rootPath, "root", "", "")
	flags.StringVar(&out, "out", "", "")
	flags.Var(&keys, "key", "")
	err := flags.Parse(args)
	signs := keyid == "" && (kind == "") != (expire == "") && rootPath != "" && len(keys) > 0
	reads := keyid != "" && kind == "" && expire == "" && rootPath == "" && len(keys) == 0
	if err != nil || (!signs && !reads) || out == "" || flags.NArg() != 0 {
		fmt.Fprintln(errw, "usage: mkreserved (--kind certs|images | --expire DIR) --root root.json --key FILE [--key FILE]... --out FILE | mkreserved --keyid PUBFILE --out FILE")
		return 2
	}
	switch {
	case reads:
		err = KeyID(keyid, out)
	case expire != "":
		err = Expire(expire, rootPath, keys, out, now)
	default:
		err = Make(kind, rootPath, keys, out, now)
	}
	if err != nil {
		fmt.Fprintf(errw, "mkreserved: %v\n", err)
		return 1
	}
	return 0
}

// reservedKinds are the kinds this tool makes, and only these: making any other kind is the product builder's job.
func reservedKinds() map[string]signv1.Kind {
	return map[string]signv1.Kind{"certs": signv1.Kind_KIND_CERTS, "images": signv1.Kind_KIND_IMAGES}
}

// Make writes the file. It signs with the given keys, checks the signature against the root with the reader a server uses,
// and writes the file only after that read-back passed, by a rename, so a file that exists is a file the reader accepted.
func Make(kind, rootPath string, keyPaths []string, out string, now time.Time) error {
	k, ok := reservedKinds()[kind]
	if !ok {
		return errors.New("the kind is certs or images: any other kind is built by ctrlz-release")
	}
	root, signers, err := readSigners(rootPath, keyPaths)
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(payload))
	v := manifest.VersionNumber(now.Unix())
	m := &signv1.Manifest{
		Kind: k, Version: v, MinVersion: v, CreatedAt: now.Unix(), ExpiresAt: now.Add(lifetime).Unix(),
		Files: []*signv1.FileEntry{{Path: payloadName, Sha256: sum[:], Size: uint64(len(payload))}},
	}
	if err := manifest.CheckManifest(m); err != nil {
		return err
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		return err
	}
	env := &signv1.Envelope{PayloadType: manifest.ManifestPayloadType(k), Payload: raw}
	if err := trust.SignManifest(env, signers, root, now); err != nil {
		return err
	}
	open := func(string) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader([]byte(payload))), nil }
	archive, err := writeArchive(env, m, open)
	if err != nil {
		return err
	}
	// The reader a panel runs, with nothing held: what it accepts here it accepts in the lab.
	got, err := readArchive(archive, root, k, now)
	if err != nil {
		return fmt.Errorf("the file is refused by the archive reader: %w", err)
	}
	if got.Kind != k {
		return errors.New("the archive reader returned another kind")
	}
	return trust.WriteNew(out, archive, 0o644)
}

// How long ago the file Expire writes ran out, and how long it was valid before that: a data kind's 90 days, so that it looks
// like a base that was left lying too long.
const (
	expiredFor   = time.Hour
	dataLifetime = 90 * 24 * time.Hour
)

// Expire writes the services bundle of dir, a directory `build dir` wrote with its unsigned manifest beside it, signed as a
// good one and dated in the past. The content and the version stay, so the date is the one fault a panel can find. It writes the
// file only after the reader of a panel refused it for the date today and took it an hour before it ran out.
func Expire(dir, rootPath string, keyPaths []string, out string, now time.Time) error {
	root, signers, err := readSigners(rootPath, keyPaths)
	if err != nil {
		return err
	}
	unsigned := release.UnsignedPath(dir)
	raw, err := fs.ReadFile(os.DirFS(filepath.Dir(unsigned)), filepath.Base(unsigned))
	if err != nil {
		return fmt.Errorf("the unsigned manifest of the directory: %w", err)
	}
	env := &signv1.Envelope{}
	if err := protojson.Unmarshal(raw, env); err != nil {
		return errors.New("the unsigned manifest does not read")
	}
	m := &signv1.Manifest{}
	if err := proto.Unmarshal(env.GetPayload(), m); err != nil || m.Kind != signv1.Kind_KIND_SERVICES {
		return errors.New("only a services bundle is dated in the past")
	}
	expires := now.Add(-expiredFor)
	m.CreatedAt, m.ExpiresAt = expires.Add(-dataLifetime).Unix(), expires.Unix()
	if env.Payload, err = (proto.MarshalOptions{Deterministic: true}).Marshal(m); err != nil {
		return err
	}
	if err := trust.SignManifest(env, signers, root, now); err != nil {
		return err
	}
	files := os.DirFS(dir)
	archive, err := writeArchive(env, m, func(p string) (io.ReadCloser, error) {
		b, err := fs.ReadFile(files, p)
		if err != nil {
			return nil, err
		}
		return io.NopCloser(bytes.NewReader(b)), nil
	})
	if err != nil {
		return err
	}
	if _, err := readArchive(archive, root, m.Kind, now); !errors.Is(err, manifest.ErrManifestExpired) {
		return fmt.Errorf("the reader does not refuse the file for its date: %v", err)
	}
	if _, err := readArchive(archive, root, m.Kind, expires.Add(-expiredFor)); err != nil {
		return fmt.Errorf("the file is refused for more than its date: %w", err)
	}
	return trust.WriteNew(out, archive, 0o644)
}

// KeyID writes the key id of the public key file at pubPath, one line. A private key file is refused: nothing here has a
// reason to read one.
func KeyID(pubPath, out string) error {
	b, err := trust.ReadKeyFile(pubPath)
	if err != nil {
		return fmt.Errorf("key file %s: %w", filepath.Base(pubPath), err)
	}
	pub, err := trust.ParsePublic(b)
	if err != nil {
		return fmt.Errorf("key file %s: %w", filepath.Base(pubPath), err)
	}
	return trust.WriteNew(out, []byte(trust.KeyIDHex(pub)+"\n"), 0o644)
}

func readSigners(rootPath string, keyPaths []string) (*signv1.Root, []ed25519.PrivateKey, error) {
	root, err := trust.ReadRootFile(rootPath)
	if err != nil {
		return nil, nil, fmt.Errorf("root file: %w", err)
	}
	var signers []ed25519.PrivateKey
	for _, p := range keyPaths {
		b, err := trust.ReadKeyFile(p)
		if err != nil {
			return nil, nil, fmt.Errorf("key file %s: %w", filepath.Base(p), err)
		}
		priv, err := trust.ParsePrivate(b)
		if err != nil {
			return nil, nil, fmt.Errorf("key file %s: %w", filepath.Base(p), err)
		}
		signers = append(signers, priv)
	}
	return root, signers, nil
}

func writeArchive(env *signv1.Envelope, m *signv1.Manifest, open func(string) (io.ReadCloser, error)) ([]byte, error) {
	var buf bytes.Buffer
	if err := manifest.WriteArchive(&buf, env, m, open); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func readArchive(archive []byte, root *signv1.Root, k signv1.Kind, at time.Time) (*signv1.Manifest, error) {
	return manifest.ReadArchive(bytes.NewReader(archive), root, k, at.Unix(),
		func(signv1.Kind) uint64 { return 0 },
		func(string, uint64) (io.WriteCloser, error) { return discard{}, nil })
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }
func (discard) Close() error                { return nil }
